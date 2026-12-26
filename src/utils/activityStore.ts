import { useEffect, useState } from 'react';
import type { ActivityKind, ActivitySnapshot, ActivityTask } from '../../shared/types/index.ts';
import { api } from '../api.ts';

export const SCAN_ACTIVITY_KINDS: ReadonlySet<ActivityKind> = new Set([
  'manual-scan',
  'local-scan',
  'domain-scan',
  'feed-sync',
]);

type Listener = () => void;

let currentSnapshot: ActivitySnapshot | null = null;
let stoppingGlobal = false;
const listeners = new Set<Listener>();
let pollBridge: (() => Promise<void>) | null = null;

function emit() {
  for (const l of listeners) l();
}

export function publishActivitySnapshot(snapshot: ActivitySnapshot | null): void {
  currentSnapshot = snapshot;
  emit();
}

export function registerActivityPollBridge(fn: (() => Promise<void>) | null): void {
  pollBridge = fn;
}

export async function refreshActivitySnapshot(): Promise<ActivitySnapshot | null> {
  try {
    if (pollBridge) {
      await pollBridge();
      return currentSnapshot;
    }
    const snap = await api.getActivity();
    publishActivitySnapshot(snap);
    return snap;
  } catch {
    return currentSnapshot;
  }
}

export function triggerActivityStartPoll(): void {
  if (typeof window === 'undefined') return;
  window.setTimeout(() => {
    void refreshActivitySnapshot();
  }, 60);
  window.setTimeout(() => {
    void refreshActivitySnapshot();
  }, 380);
}

export function getActiveScanFromSnapshot(snapshot: ActivitySnapshot | null): ActivityTask | null {
  if (!snapshot?.active?.length) return null;
  return snapshot.active.find((t) => SCAN_ACTIVITY_KINDS.has(t.kind)) ?? null;
}

export async function stopActiveScanGlobal(): Promise<void> {
  if (stoppingGlobal) return;
  stoppingGlobal = true;
  emit();
  try {
    const activeScan = getActiveScanFromSnapshot(currentSnapshot);
    if (activeScan) {
      await api.stopActivity(activeScan.id);
    } else {
      await api.stopAllActivities();
    }
    const snap = await api.getActivity();
    publishActivitySnapshot(snap);
  } catch {
    // Polling will reconcile state
  } finally {
    stoppingGlobal = false;
    emit();
  }
}

export function useActiveScan(): {
  snapshot: ActivitySnapshot | null;
  activeScan: ActivityTask | null;
  stoppingScan: boolean;
  stopActiveScan: () => Promise<void>;
  refreshActivitySnapshot: () => Promise<ActivitySnapshot | null>;
} {
  const [, setTick] = useState(0);

  useEffect(() => {
    const onUpdate = () => setTick((t) => t + 1);
    listeners.add(onUpdate);
    return () => {
      listeners.delete(onUpdate);
    };
  }, []);

  const activeScan = getActiveScanFromSnapshot(currentSnapshot);
  return {
    snapshot: currentSnapshot,
    activeScan,
    stoppingScan: stoppingGlobal,
    stopActiveScan: stopActiveScanGlobal,
    refreshActivitySnapshot,
  };
}
