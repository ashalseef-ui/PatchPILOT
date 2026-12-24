import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  PauseCircle,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import React from 'react';

type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const TONE_TEXT: Record<Tone, string> = {
  success: 'text-emerald-700 dark:text-emerald-400',
  warning: 'text-amber-700 dark:text-amber-400',
  danger: 'text-red-700 dark:text-red-400',
  info: 'text-blue-700 dark:text-sky-400',
  neutral: 'text-slate-500 dark:text-slate-400',
};

function resolveTone(status: string): {
  tone: Tone;
  Icon: React.ComponentType<{ className?: string }>;
} {
  const s = status.toLowerCase();
  if (
    s === 'compliant' ||
    s === 'healthy' ||
    s === 'completed' ||
    s === 'succeeded' ||
    s === 'approved' ||
    s === 'online' ||
    s === 'verified' ||
    s === 'supported' ||
    s === 'persisted' ||
    s === 'active'
  ) {
    return { tone: 'success', Icon: CheckCircle2 };
  }
  if (
    s === 'failed' ||
    s === 'auth failed' ||
    s === 'safety failed' ||
    s === 'exec failed' ||
    s === 'wake timeout' ||
    s === 'failed: wake timeout' ||
    s === 'unreachable' ||
    s === 'critical' ||
    s === 'critical production' ||
    s === 'rejected' ||
    s === 'end of life' ||
    s === 'offline' ||
    s === 'rolled back' ||
    s === 'missing' ||
    s === 'unsaved' ||
    s === 'quarantined' ||
    s === 'terminal failure'
  ) {
    return {
      tone: 'danger',
      Icon:
        s === 'quarantined' || s === 'auth failed' || s === 'safety failed'
          ? ShieldAlert
          : s === 'wake timeout' || s === 'failed: wake timeout'
            ? Clock
            : XCircle,
    };
  }
  if (
    s === 'paused' ||
    s === 'partially completed' ||
    s === 'reboot required' ||
    s === 'stale' ||
    s === 'degraded' ||
    s === 'important' ||
    s === 'high' ||
    s === 'high-risk' ||
    s === 'end of support soon' ||
    s === 'extended support' ||
    s === 'pending' ||
    s === 'pending approval' ||
    s === 'verification pending' ||
    s === 'deferred' ||
    s === 'stopped' ||
    s === 'unverified' ||
    s === 'expired'
  ) {
    return { tone: 'warning', Icon: s === 'deferred' || s === 'expired' ? Clock : AlertTriangle };
  }
  if (
    s === 'running' ||
    s === 'downloading' ||
    s === 'installing' ||
    s === 'scheduled' ||
    s === 'queued' ||
    s === 'verifying' ||
    s === 'backing up' ||
    s === 'waiting wol'
  ) {
    return { tone: 'info', Icon: s === 'queued' || s === 'scheduled' || s === 'waiting wol' ? Clock : RefreshCw };
  }
  if (
    s === 'excluded' ||
    s === 'cancelled' ||
    s === 'skipped' ||
    s === 'skipped (excluded)' ||
    s === 'not executed'
  ) {
    return { tone: 'neutral', Icon: Ban };
  }
  if (s === 'not assessed') {
    return { tone: 'warning', Icon: ShieldAlert };
  }
  return { tone: 'neutral', Icon: PauseCircle };
}

/**
 * Unboxed semantic status label — conveys state via crisp color + accessible
 * icon + explicit text without cluttered bordered pill enclosures.
 */
export function StatusBadge({
  label,
  toneOverride,
  compact = false,
}: {
  label: string;
  toneOverride?: Tone;
  compact?: boolean;
}) {
  const resolved = resolveTone(label);
  const tone = toneOverride ?? resolved.tone;
  const Icon = resolved.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1 font-medium whitespace-nowrap shrink-0 ${
        compact ? 'text-[11px]' : 'text-xs'
      } ${TONE_TEXT[tone]}`}
    >
      <Icon className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}
