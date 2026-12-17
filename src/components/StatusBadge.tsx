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

const TONE_STYLES: Record<Tone, string> = {
  success: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  warning: 'bg-amber-50 text-amber-800 border-amber-200',
  danger: 'bg-red-50 text-red-800 border-red-200',
  info: 'bg-blue-50 text-blue-800 border-blue-200',
  neutral: 'bg-slate-100 text-slate-700 border-slate-200',
};

function resolveTone(status: string): { tone: Tone; Icon: React.ComponentType<{ className?: string }> } {
  const s = status.toLowerCase();
  if (
    s === 'compliant' ||
    s === 'healthy' ||
    s === 'completed' ||
    s === 'succeeded' ||
    s === 'approved' ||
    s === 'online' ||
    s === 'verified' ||
    s === 'supported'
  ) {
    return { tone: 'success', Icon: CheckCircle2 };
  }
  if (
    s === 'failed' ||
    s === 'unreachable' ||
    s === 'critical' ||
    s === 'critical production' ||
    s === 'rejected' ||
    s === 'end of life' ||
    s === 'offline' ||
    s === 'rolled back'
  ) {
    return { tone: 'danger', Icon: XCircle };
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
    s === 'verification pending'
  ) {
    return { tone: 'warning', Icon: AlertTriangle };
  }
  if (
    s === 'running' ||
    s === 'downloading' ||
    s === 'installing' ||
    s === 'scheduled' ||
    s === 'queued' ||
    s === 'verifying' ||
    s === 'backing up'
  ) {
    return { tone: 'info', Icon: s === 'queued' || s === 'scheduled' ? Clock : RefreshCw };
  }
  if (s === 'excluded' || s === 'cancelled' || s === 'skipped') {
    return { tone: 'neutral', Icon: Ban };
  }
  if (s === 'not assessed') {
    return { tone: 'warning', Icon: ShieldAlert };
  }
  return { tone: 'neutral', Icon: PauseCircle };
}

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
      className={`inline-flex items-center gap-1 rounded border font-medium whitespace-nowrap shrink-0 ${
        compact ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-xs'
      } ${TONE_STYLES[tone]}`}
    >
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function SimulatedTag({ label = 'Simulated' }: { label?: string }) {
  return (
    <span className="inline-flex items-center rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 text-[11px] font-mono font-medium text-slate-700 whitespace-nowrap shrink-0">
      {label}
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
