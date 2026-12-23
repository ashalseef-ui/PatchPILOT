const deferredRetryTimers = new Map<string, NodeJS.Timeout>();

function deferredTimerKey(deploymentId: string, assetId: string): string {
  return `${deploymentId}:${assetId}`;
}

/**
 * Registers (replacing any previous) deferred retry timer for a deployment + asset pair.
 */
export function registerDeferredRetryTimer(
  deploymentId: string,
  assetId: string,
  delayMs: number,
  callback: () => void
): void {
  cancelDeferredInstallRetries(deploymentId, assetId);
  const key = deferredTimerKey(deploymentId, assetId);
  const timer = setTimeout(() => {
    deferredRetryTimers.delete(key);
    callback();
  }, Math.max(10, delayMs));
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  deferredRetryTimers.set(key, timer);
}

/**
 * Cancels scheduled 3-minute deferred install retry timers for a deployment (or single asset).
 * Returns the number of pending timers cleared.
 */
export function cancelDeferredInstallRetries(deploymentId: string, assetId?: string): number {
  let cleared = 0;
  if (assetId) {
    const key = deferredTimerKey(deploymentId, assetId);
    const timer = deferredRetryTimers.get(key);
    if (timer) {
      clearTimeout(timer);
      deferredRetryTimers.delete(key);
      cleared++;
    }
    return cleared;
  }
  const prefix = `${deploymentId}:`;
  for (const [key, timer] of Array.from(deferredRetryTimers.entries())) {
    if (key.startsWith(prefix)) {
      clearTimeout(timer);
      deferredRetryTimers.delete(key);
      cleared++;
    }
  }
  return cleared;
}
