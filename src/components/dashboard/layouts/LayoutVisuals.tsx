import {
  AlignLeft,
  Columns2,
  Grid2x2,
  LayoutDashboard,
  LayoutGrid,
  ListChecks,
} from 'lucide-react';
import { useState } from 'react';
import type { WorkspaceViewMode } from './layoutMetrics.ts';

export const WORKSPACE_VIEW_OPTIONS: Array<{
  id: WorkspaceViewMode;
  label: string;
  Icon: typeof LayoutDashboard;
}> = [
  { id: 'classic', label: 'Classic', Icon: LayoutDashboard },
  { id: 'bento-hub', label: 'Bento', Icon: LayoutGrid },
  { id: 'split-inspector', label: 'Split', Icon: Columns2 },
  { id: 'action-deck', label: 'Deck', Icon: ListChecks },
  { id: 'fleet-map', label: 'Map', Icon: Grid2x2 },
  { id: 'swiss-editorial', label: 'Swiss', Icon: AlignLeft },
];

export function WorkspaceModeBar({
  mode,
  onChange,
}: {
  mode: WorkspaceViewMode;
  onChange: (next: WorkspaceViewMode) => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Overview layout style"
      className="inline-flex items-center gap-0.5 p-1 rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] overflow-x-auto max-w-full"
    >
      {WORKSPACE_VIEW_OPTIONS.map(({ id, label, Icon }) => {
        const active = mode === id;
        return (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(id)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-semibold whitespace-nowrap shrink-0 transition-all ${
              active
                ? 'bg-[var(--pp-surface-elevated)] text-[var(--pp-text)] shadow-sm border border-[var(--pp-border)]'
                : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] border border-transparent'
            }`}
          >
            <Icon className="w-3 h-3 shrink-0" style={active ? { color: 'var(--nw-accent-text)' } : undefined} />
            <span>{label}</span>
          </button>
        );
      })}
    </div>
  );
}

export function LiveComplianceRing({
  value,
  size = 112,
  stroke = 10,
  label,
}: {
  value: number;
  size?: number;
  stroke?: number;
  label?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(value)));
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);
  const gradId = `pp-live-ring-${size}`;

  return (
    <div className="relative inline-flex items-center justify-center shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <defs>
          <linearGradient id={gradId} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="var(--nw-accent)" />
            <stop offset="100%" stopColor="var(--pp-chart-secondary)" />
          </linearGradient>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="var(--pp-chart-track)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#${gradId})`}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 520ms cubic-bezier(0.16, 1, 0.3, 1)' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
        <span
          className="font-display font-bold tabular-nums leading-none text-[var(--pp-text)]"
          style={{ fontSize: Math.round(size * 0.24) }}
        >
          {clamped}%
        </span>
        {label && (
          <span className="mt-1 text-[10px] font-medium text-[var(--pp-text-muted)]">
            {label}
          </span>
        )}
      </div>
    </div>
  );
}

export function LiveTrendAreaChart({
  points,
}: {
  points: Array<{ label: string; value: number; meta?: string }>;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const safePoints = points.length >= 2 ? points.slice(-14) : [];

  if (safePoints.length < 2) {
    return (
      <div className="h-[120px] flex items-center justify-center text-xs text-[var(--pp-text-muted)]">
        Compliance history will appear after your first check-in.
      </div>
    );
  }

  const w = 380;
  const h = 112;
  const padX = 14;
  const padY = 12;
  const innerW = w - padX * 2;
  const innerH = h - padY * 2;

  const minVal = Math.max(0, Math.min(...safePoints.map((p) => p.value)) - 8);
  const maxVal = Math.min(100, Math.max(minVal + 12, 100, ...safePoints.map((p) => p.value)));

  const coords = safePoints.map((p, i) => ({
    ...p,
    x: padX + (i / (safePoints.length - 1)) * innerW,
    y: padY + (1 - (p.value - minVal) / Math.max(1, maxVal - minVal)) * innerH,
  }));

  const linePath = coords.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x} ${pt.y}`).join(' ');
  const areaPath = `${linePath} L ${coords[coords.length - 1].x} ${h - padY} L ${coords[0].x} ${h - padY} Z`;
  const active = hoverIdx !== null ? coords[hoverIdx] : coords[coords.length - 1];

  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="font-medium text-[var(--pp-text-muted)]">
          {hoverIdx !== null ? active.label : 'Compliance trend'}
        </span>
        <span className="font-semibold tabular-nums text-[var(--pp-text)]">
          {Math.round(active.value)}%
          {active.meta ? (
            <span className="font-normal text-[var(--pp-text-muted)]"> · {active.meta}</span>
          ) : null}
        </span>
      </div>
      <div className="relative w-full" onMouseLeave={() => setHoverIdx(null)}>
        <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-[112px] overflow-visible">
          <defs>
            <linearGradient id="pp-live-area-grad" x1="0%" y1="0%" x2="0%" y2="100%">
              <stop offset="0%" stopColor="var(--nw-accent)" stopOpacity={0.34} />
              <stop offset="100%" stopColor="var(--nw-accent)" stopOpacity={0} />
            </linearGradient>
          </defs>
          {[0, 0.5, 1].map((t) => (
            <line
              key={t}
              x1={padX}
              x2={w - padX}
              y1={padY + t * innerH}
              y2={padY + t * innerH}
              stroke="var(--pp-chart-grid)"
              strokeDasharray="3 4"
            />
          ))}
          <path d={areaPath} fill="url(#pp-live-area-grad)" />
          <path
            d={linePath}
            fill="none"
            stroke="var(--nw-accent)"
            strokeWidth={2.2}
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <line
            x1={active.x}
            x2={active.x}
            y1={padY}
            y2={h - padY}
            stroke="var(--nw-accent)"
            strokeOpacity={0.35}
            strokeDasharray="2 3"
          />
          <circle
            cx={active.x}
            cy={active.y}
            r={4.5}
            fill="var(--nw-accent)"
            stroke="var(--pp-chart-dot-bg)"
            strokeWidth={2.5}
          />
          {coords.map((pt, i) => (
            <rect
              key={`${pt.label}-${i}`}
              x={pt.x - innerW / coords.length / 2}
              y={0}
              width={innerW / coords.length}
              height={h}
              fill="transparent"
              className="cursor-pointer"
              onMouseEnter={() => setHoverIdx(i)}
            />
          ))}
        </svg>
        <div className="flex items-center justify-between text-[10px] font-mono text-[var(--pp-text-muted)] px-1">
          <span>{coords[0].label}</span>
          <span>{coords[Math.floor(coords.length / 2)].label}</span>
          <span>{coords[coords.length - 1].label}</span>
        </div>
      </div>
    </div>
  );
}

export function LiveBarSparkline({
  points,
}: {
  points: Array<{ label: string; value: number }>;
}) {
  const recent = points.slice(-14);
  if (recent.length === 0) return null;
  const max = Math.max(100, ...recent.map((p) => p.value));

  return (
    <div className="space-y-1.5">
      <div className="h-14 flex items-end gap-1.5">
        {recent.map((p, idx) => {
          const isLast = idx === recent.length - 1;
          const hPct = Math.max(12, Math.round((p.value / max) * 100));
          return (
            <div
              key={`${p.label}-${idx}`}
              title={`${p.label}: ${Math.round(p.value)}%`}
              className="flex-1 rounded-[2px] transition-all"
              style={{
                height: `${hPct}%`,
                backgroundColor: isLast ? 'var(--nw-accent)' : 'var(--pp-text)',
                opacity: isLast ? 1 : 0.78,
              }}
            />
          );
        })}
      </div>
      <div className="flex items-center justify-between text-[10px] text-[var(--pp-text-muted)]">
        <span>Last {recent.length} days</span>
        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: 'var(--nw-accent)' }} />
      </div>
    </div>
  );
}

export function LiveHealthSegmentBar({
  healthy,
  ready,
  reboot,
  failed,
}: {
  healthy: number;
  ready: number;
  reboot: number;
  failed: number;
}) {
  const total = Math.max(1, healthy + ready + reboot + failed);
  const seg = [
    { key: 'ok', count: healthy, color: '#10b981', label: 'Up to date' },
    { key: 'ready', count: ready, color: 'var(--nw-accent)', label: 'Ready' },
    { key: 'reboot', count: reboot, color: '#f59e0b', label: 'Reboot' },
    { key: 'failed', count: failed, color: '#ef4444', label: 'Login failed' },
  ];

  return (
    <div className="space-y-2">
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-[var(--pp-chart-track)]">
        {seg.map((s) =>
          s.count > 0 ? (
            <div
              key={s.key}
              title={`${s.label}: ${s.count}`}
              style={{
                width: `${(s.count / total) * 100}%`,
                backgroundColor: s.color,
                transition: 'width 420ms cubic-bezier(0.16, 1, 0.3, 1)',
              }}
            />
          ) : null
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[var(--pp-text-muted)]">
        {seg.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-1.5 tabular-nums">
            <span className="h-2 w-2 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
            <span>{s.label}</span>
            <strong className="text-[var(--pp-text)]">{s.count}</strong>
          </span>
        ))}
      </div>
    </div>
  );
}
