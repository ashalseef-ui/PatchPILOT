import React, { useMemo, useState } from 'react';

export interface ChartDatum {
  key: string;
  label: string;
  value: number;
  secondary?: string;
  color: string;
  percent?: number;
}

export interface RadialGaugeProps {
  title: string;
  value: number | null;
  max?: number;
  unit?: string;
  subtitle: string;
  detailLine?: string;
  tone?: 'blue' | 'emerald' | 'amber' | 'red' | 'slate';
  invertTone?: boolean;
  embedded?: boolean;
  onClick?: () => void;
}

const TONE_STROKES: Record<NonNullable<RadialGaugeProps['tone']>, string> = {
  blue: '#1d4ed8',
  emerald: '#16a34a',
  amber: '#d97706',
  red: '#dc2626',
  slate: '#64748b',
};

const TONE_TEXT: Record<NonNullable<RadialGaugeProps['tone']>, string> = {
  blue: 'text-blue-700',
  emerald: 'text-emerald-700',
  amber: 'text-amber-700',
  red: 'text-red-700',
  slate: 'text-slate-600',
};

function resolveAutoTone(
  percent: number,
  explicitTone: RadialGaugeProps['tone'] | undefined,
  invertTone: boolean
): NonNullable<RadialGaugeProps['tone']> {
  if (explicitTone) return explicitTone;
  if (invertTone) {
    if (percent >= 85) return 'red';
    if (percent >= 70) return 'amber';
    return 'emerald';
  }
  if (percent >= 85) return 'emerald';
  if (percent >= 60) return 'amber';
  return 'red';
}

export function RadialGauge({
  title,
  value,
  max = 100,
  unit = '%',
  subtitle,
  detailLine,
  tone,
  invertTone = false,
  embedded = false,
  onClick,
}: RadialGaugeProps) {
  const [hovered, setHovered] = useState(false);

  const hasValue = value !== null && Number.isFinite(value);
  const ratio = hasValue && max > 0 ? Math.max(0, Math.min(1, value / max)) : 0;
  const pct = ratio * 100;
  const resolvedTone = hasValue ? resolveAutoTone(pct, tone, invertTone) : 'slate';

  // 240-degree sweep arc centered at bottom gap
  const size = 136;
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2 - 4;
  const cx = size / 2;
  const cy = size / 2 + 6;
  const startAngle = 150;
  const sweepAngle = 240;

  const polarToCartesian = (angleDeg: number) => {
    const rad = (angleDeg * Math.PI) / 180;
    return {
      x: cx + radius * Math.cos(rad),
      y: cy + radius * Math.sin(rad),
    };
  };

  const describeArc = (start: number, end: number) => {
    const s = polarToCartesian(start);
    const e = polarToCartesian(end);
    const largeArc = Math.abs(end - start) > 180 ? 1 : 0;
    return `M ${s.x.toFixed(2)} ${s.y.toFixed(2)} A ${radius.toFixed(2)} ${radius.toFixed(2)} 0 ${largeArc} 1 ${e.x.toFixed(2)} ${e.y.toFixed(2)}`;
  };

  const arcLength = (2 * Math.PI * radius * sweepAngle) / 360;
  const dashOffset = arcLength * (1 - ratio);
  const fullArcPath = describeArc(startAngle, startAngle + sweepAngle);

  const displayValue = hasValue
    ? unit === '%'
      ? `${Math.round(value)}`
      : value >= 100
        ? value.toFixed(0)
        : value.toFixed(1).replace(/\.0$/, '')
    : '—';

  const interactiveClass = onClick
    ? embedded
      ? 'cursor-pointer focus:outline-none focus:ring-2 focus:ring-blue-600/20 rounded'
      : 'cursor-pointer hover:border-slate-300 hover:bg-slate-50/40 focus:outline-none focus:ring-2 focus:ring-blue-600/20'
    : '';

  const containerClass = embedded
    ? `flex flex-col justify-between transition-colors ${interactiveClass}`
    : `rounded-lg border border-slate-200 bg-white p-4 flex flex-col justify-between transition-colors ${interactiveClass}`;

  return (
    <div
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onClick={onClick}
      onKeyDown={
        onClick
          ? (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onClick();
              }
            }
          : undefined
      }
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className={containerClass}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
          {title}
        </div>
        {onClick && (
          <span
            className={`text-[11px] font-medium transition-colors ${
              hovered ? 'text-blue-700' : 'text-slate-400'
            }`}
          >
            Inspect
          </span>
        )}
      </div>

      <div className="flex flex-col items-center my-1">
        <svg
          width={size}
          height={98}
          viewBox={`0 0 ${size} 108`}
          className="overflow-visible select-none"
          aria-label={`${title}: ${hasValue ? `${displayValue}${unit}` : 'No data'}`}
        >
          <path
            d={fullArcPath}
            fill="none"
            stroke="#e2e8f0"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
          />
          {hasValue && ratio > 0 && (
            <path
              d={fullArcPath}
              fill="none"
              stroke={TONE_STROKES[resolvedTone]}
              strokeWidth={hovered ? strokeWidth + 1.5 : strokeWidth}
              strokeLinecap="round"
              strokeDasharray={arcLength}
              strokeDashoffset={dashOffset}
              style={{
                transition: 'stroke-dashoffset 520ms cubic-bezier(0.22, 1, 0.36, 1), stroke-width 150ms ease',
              }}
            />
          )}
          <text
            x={cx}
            y={cy + 2}
            textAnchor="middle"
            className="fill-slate-900 font-display font-bold tabular-nums"
            style={{ fontSize: '26px' }}
          >
            {displayValue}
            {hasValue && (
              <tspan className="fill-slate-500 font-sans font-medium" style={{ fontSize: '12px' }}>
                {unit}
              </tspan>
            )}
          </text>
          <text
            x={cx}
            y={cy + 20}
            textAnchor="middle"
            className={`font-sans font-medium ${TONE_TEXT[resolvedTone]}`}
            style={{ fontSize: '11px' }}
          >
            {hasValue ? subtitle : 'Awaiting scan'}
          </text>
        </svg>
      </div>

      <div className="text-[11px] text-slate-500 text-center tabular-nums truncate min-h-[16px]">
        {detailLine || ''}
      </div>
    </div>
  );
}

export function InteractiveDonutChart({
  data,
  centerLabel,
  emptyMessage = 'No data collected yet.',
  onSelect,
}: {
  data: ChartDatum[];
  centerLabel: string;
  emptyMessage?: string;
  onSelect?: (datum: ChartDatum) => void;
}) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const nonZero = useMemo(() => data.filter((d) => d.value > 0), [data]);
  const total = useMemo(() => nonZero.reduce((acc, d) => acc + d.value, 0), [nonZero]);

  if (total === 0) {
    return (
      <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
        {emptyMessage}
      </div>
    );
  }

  const size = 168;
  const strokeWidth = 22;
  const radius = (size - strokeWidth) / 2 - 6;
  const circumference = 2 * Math.PI * radius;

  let cumulativeOffset = 0;
  const segments = nonZero.map((d) => {
    const frac = d.value / total;
    const len = frac * circumference;
    const seg = {
      datum: d,
      frac,
      dashArray: `${Math.max(len - 1.5, 0.5)} ${circumference}`,
      dashOffset: -cumulativeOffset,
    };
    cumulativeOffset += len;
    return seg;
  });

  const activeDatum = nonZero.find((d) => d.key === hoveredKey) || null;
  const centerValue = activeDatum ? activeDatum.value : total;
  const centerSub = activeDatum ? activeDatum.label : centerLabel;
  const centerPct = activeDatum ? `${Math.round((activeDatum.value / total) * 100)}%` : '100%';

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6">
      <div className="relative shrink-0">
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="select-none">
          <g transform={`rotate(-90 ${size / 2} ${size / 2})`}>
            <circle
              cx={size / 2}
              cy={size / 2}
              r={radius}
              fill="none"
              stroke="#f1f5f9"
              strokeWidth={strokeWidth}
            />
            {segments.map(({ datum, dashArray, dashOffset }) => {
              const isActive = hoveredKey === datum.key;
              const isDimmed = hoveredKey !== null && !isActive;
              return (
                <circle
                  key={datum.key}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  stroke={datum.color}
                  strokeWidth={isActive ? strokeWidth + 4 : strokeWidth}
                  strokeDasharray={dashArray}
                  strokeDashoffset={dashOffset}
                  opacity={isDimmed ? 0.35 : 1}
                  className={onSelect ? 'cursor-pointer' : ''}
                  style={{ transition: 'stroke-width 160ms ease, opacity 160ms ease' }}
                  onMouseEnter={() => setHoveredKey(datum.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                  onClick={() => onSelect?.(datum)}
                />
              );
            })}
          </g>
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center px-6">
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums leading-none">
            {centerValue.toLocaleString()}
          </div>
          <div className="text-[11px] font-medium text-slate-600 mt-1 truncate max-w-[96px]">
            {centerSub}
          </div>
          <div className="font-mono text-[10px] text-slate-400 tabular-nums">{centerPct}</div>
        </div>
      </div>

      <div className="flex-1 w-full space-y-1.5 min-w-0">
        {nonZero.map((d) => {
          const isActive = hoveredKey === d.key;
          const pct = Math.round((d.value / total) * 100);
          return (
            <button
              key={d.key}
              type="button"
              onMouseEnter={() => setHoveredKey(d.key)}
              onMouseLeave={() => setHoveredKey(null)}
              onClick={() => onSelect?.(d)}
              className={`w-full flex items-center justify-between gap-3 px-2.5 py-1.5 rounded text-left text-xs transition-colors ${
                isActive ? 'bg-slate-100' : 'hover:bg-slate-50'
              } ${onSelect ? 'cursor-pointer' : 'cursor-default'}`}
            >
              <span className="flex items-center gap-2 min-w-0">
                <span
                  className="w-2.5 h-2.5 rounded-sm shrink-0"
                  style={{ backgroundColor: d.color }}
                />
                <span className="font-medium text-slate-800 truncate">{d.label}</span>
              </span>
              <span className="flex items-center gap-3 shrink-0 font-mono tabular-nums text-[11px]">
                <span className="text-slate-900 font-semibold">{d.value.toLocaleString()}</span>
                <span className="text-slate-400 w-8 text-right">{pct}%</span>
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function InteractiveBarChart({
  data,
  valueUnit = '',
  emptyMessage = 'No data available for this breakdown.',
  maxValue,
  onSelect,
}: {
  data: ChartDatum[];
  valueUnit?: string;
  emptyMessage?: string;
  maxValue?: number;
  onSelect?: (datum: ChartDatum) => void;
}) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const topVal = useMemo(() => {
    if (maxValue !== undefined && maxValue > 0) return maxValue;
    return Math.max(1, ...data.map((d) => d.value));
  }, [data, maxValue]);

  if (data.length === 0) {
    return (
      <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {data.map((d) => {
        const pctWidth = Math.max(0, Math.min(100, (d.value / topVal) * 100));
        const isHovered = hoveredKey === d.key;
        return (
          <button
            key={d.key}
            type="button"
            onMouseEnter={() => setHoveredKey(d.key)}
            onMouseLeave={() => setHoveredKey(null)}
            onClick={() => onSelect?.(d)}
            className={`w-full text-left group rounded px-2 py-1.5 -mx-2 transition-colors ${
              isHovered ? 'bg-slate-50' : ''
            } ${onSelect ? 'cursor-pointer' : 'cursor-default'}`}
          >
            <div className="flex items-center justify-between gap-3 text-xs mb-1">
              <span className="font-medium text-slate-800 truncate group-hover:text-blue-700 transition-colors">
                {d.label}
              </span>
              <span className="flex items-center gap-2 shrink-0 tabular-nums font-mono text-[11px]">
                {d.secondary && <span className="text-slate-400">{d.secondary}</span>}
                <span className="font-semibold text-slate-900">
                  {d.value.toLocaleString()}
                  {valueUnit}
                </span>
              </span>
            </div>
            <div className="h-2.5 w-full bg-slate-100 rounded-sm overflow-hidden">
              <div
                className="h-full rounded-sm transition-all duration-500"
                style={{
                  width: `${pctWidth}%`,
                  backgroundColor: d.color,
                  opacity: hoveredKey && !isHovered ? 0.55 : 1,
                }}
              />
            </div>
          </button>
        );
      })}
    </div>
  );
}

export interface AreaPoint {
  label: string;
  value: number;
  meta?: string;
}

export function InteractiveAreaChart({
  points,
  unit = '%',
  color = '#1d4ed8',
  emptyMessage = 'Trend data will appear after scans are recorded.',
}: {
  points: AreaPoint[];
  unit?: string;
  color?: string;
  emptyMessage?: string;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (points.length === 0) {
    return (
      <div className="py-12 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
        {emptyMessage}
      </div>
    );
  }

  const width = 620;
  const height = 190;
  const padL = 38;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const yMax = unit === '%' ? 100 : Math.max(10, Math.ceil(Math.max(...points.map((p) => p.value)) * 1.15));
  const yTicks = unit === '%' ? [0, 25, 50, 75, 100] : [0, Math.round(yMax / 2), yMax];

  const coords = points.map((p, i) => {
    const x = points.length === 1 ? padL + plotW / 2 : padL + (i / (points.length - 1)) * plotW;
    const y = padT + plotH - (Math.max(0, Math.min(yMax, p.value)) / yMax) * plotH;
    return { x, y, point: p };
  });

  const linePath = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(2)} ${c.y.toFixed(2)}`).join(' ');
  const areaPath =
    coords.length > 1
      ? `${linePath} L ${coords[coords.length - 1].x.toFixed(2)} ${(padT + plotH).toFixed(2)} L ${coords[0].x.toFixed(2)} ${(padT + plotH).toFixed(2)} Z`
      : '';

  const active = hoverIdx !== null ? coords[hoverIdx] : null;
  const gradId = `pp-area-${color.replace('#', '')}`;

  return (
    <div className="relative w-full">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto overflow-visible select-none"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.18" />
            <stop offset="100%" stopColor={color} stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {yTicks.map((t) => {
          const y = padT + plotH - (t / yMax) * plotH;
          return (
            <g key={t}>
              <line
                x1={padL}
                y1={y}
                x2={width - padR}
                y2={y}
                stroke="#e2e8f0"
                strokeWidth="1"
              />
              <text
                x={padL - 8}
                y={y + 3.5}
                textAnchor="end"
                className="fill-slate-400 font-mono tabular-nums"
                style={{ fontSize: '10px' }}
              >
                {t}
                {unit}
              </text>
            </g>
          );
        })}

        {areaPath && <path d={areaPath} fill={`url(#${gradId})`} />}
        {coords.length > 1 && (
          <path d={linePath} fill="none" stroke={color} strokeWidth="2.2" strokeLinejoin="round" />
        )}

        {/* Interactive vertical crosshair */}
        {active && (
          <line
            x1={active.x}
            y1={padT}
            x2={active.x}
            y2={padT + plotH}
            stroke="#94a3b8"
            strokeWidth="1"
            strokeDasharray="3 3"
          />
        )}

        {/* Data dots & generous hover targets */}
        {coords.map((c, idx) => {
          const isHovered = hoverIdx === idx;
          return (
            <g key={`${c.point.label}-${idx}`}>
              {(isHovered || coords.length <= 12) && (
                <circle
                  cx={c.x}
                  cy={c.y}
                  r={isHovered ? 5 : 2.8}
                  fill="#ffffff"
                  stroke={color}
                  strokeWidth={isHovered ? 2.5 : 1.8}
                />
              )}
              <rect
                x={c.x - Math.max(plotW / Math.max(coords.length * 2, 2), 10)}
                y={padT}
                width={Math.max(plotW / Math.max(coords.length, 1), 20)}
                height={plotH}
                fill="transparent"
                onMouseEnter={() => setHoverIdx(idx)}
                className="cursor-crosshair"
              />
            </g>
          );
        })}

        {/* First, middle, last X labels */}
        {coords
          .filter(
            (_, i) =>
              i === 0 ||
              i === coords.length - 1 ||
              (coords.length >= 6 && i === Math.floor(coords.length / 2))
          )
          .map((c) => (
            <text
              key={`lbl-${c.point.label}`}
              x={c.x}
              y={height - 8}
              textAnchor={
                c === coords[0]
                  ? 'start'
                  : c === coords[coords.length - 1]
                    ? 'end'
                    : 'middle'
              }
              className="fill-slate-400 font-mono tabular-nums"
              style={{ fontSize: '10px' }}
            >
              {c.point.label}
            </text>
          ))}
      </svg>

      {/* Dynamic hover readout */}
      <div className="mt-1 flex items-center justify-between text-[11px] min-h-[18px] px-1">
        {active ? (
          <>
            <span className="font-medium text-slate-700">
              {active.point.label}
              {active.point.meta ? ` · ${active.point.meta}` : ''}
            </span>
            <span className="font-mono font-semibold text-blue-700 tabular-nums">
              {active.point.value}
              {unit}
            </span>
          </>
        ) : (
          <span className="text-slate-400">Hover across the graph to inspect historical points</span>
        )}
      </div>
    </div>
  );
}

export function SegmentedToggle<T extends string>({
  options,
  value,
  onChange,
}: {
  options: Array<{ value: T; label: string }>;
  value: T;
  onChange: (next: T) => void;
}) {
  return (
    <div className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 p-0.5">
      {options.map((opt) => {
        const active = value === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => onChange(opt.value)}
            className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
              active
                ? 'bg-white text-slate-900 border border-slate-200/80 shadow-[0_1px_2px_rgba(15,23,42,0.06)]'
                : 'text-slate-600 hover:text-slate-900 border border-transparent'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export interface StackedSegment {
  key: string;
  label: string;
  value: number;
  color: string;
}

export function StackedSegmentBar({
  label,
  segments,
  showCounts = true,
  onSelect,
}: {
  label?: string;
  segments: StackedSegment[];
  showCounts?: boolean;
  onSelect?: (seg: StackedSegment) => void;
}) {
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  const active = segments.find((s) => s.key === hoveredKey) || null;

  return (
    <div className="space-y-1.5">
      {label && (
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-slate-800">{label}</span>
          <span className="font-mono text-[11px] text-slate-500 tabular-nums">
            {active
              ? `${active.label}: ${active.value.toLocaleString()} (${total > 0 ? Math.round((active.value / total) * 100) : 0}%)`
              : `${total.toLocaleString()} total`}
          </span>
        </div>
      )}
      <div className="h-2.5 w-full rounded-sm bg-slate-100 overflow-hidden flex gap-[1px]">
        {total > 0 &&
          segments
            .filter((s) => s.value > 0)
            .map((s) => {
              const pct = (s.value / total) * 100;
              return (
                <button
                  key={s.key}
                  type="button"
                  title={`${s.label}: ${s.value}`}
                  onMouseEnter={() => setHoveredKey(s.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                  onClick={() => onSelect?.(s)}
                  style={{
                    width: `${pct}%`,
                    backgroundColor: s.color,
                    opacity: hoveredKey && hoveredKey !== s.key ? 0.45 : 1,
                  }}
                  className={`h-full transition-opacity ${onSelect ? 'cursor-pointer' : 'cursor-default'}`}
                />
              );
            })}
      </div>
      {showCounts && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-slate-500">
          {segments
            .filter((s) => s.value > 0)
            .map((s) => (
              <span
                key={s.key}
                onMouseEnter={() => setHoveredKey(s.key)}
                onMouseLeave={() => setHoveredKey(null)}
                className="inline-flex items-center gap-1 tabular-nums"
              >
                <span
                  className="w-2 h-2 rounded-[2px] shrink-0"
                  style={{ backgroundColor: s.color }}
                />
                <span>{s.label}</span>
                <span className="font-mono font-semibold text-slate-700">{s.value}</span>
              </span>
            ))}
        </div>
      )}
    </div>
  );
}

export function MicroMeter({
  percent,
  invertTone = true,
  widthClass = 'w-16',
}: {
  percent: number | null;
  invertTone?: boolean;
  widthClass?: string;
}) {
  if (percent === null || !Number.isFinite(percent)) {
    return <span className="font-mono text-[11px] text-slate-400">—</span>;
  }
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const color = invertTone
    ? clamped >= 85
      ? '#dc2626'
      : clamped >= 70
        ? '#d97706'
        : '#16a34a'
    : clamped >= 85
      ? '#16a34a'
      : clamped >= 60
        ? '#d97706'
        : '#dc2626';

  return (
    <div className="inline-flex items-center gap-2 justify-end">
      <div className={`h-1.5 ${widthClass} bg-slate-100 rounded-sm overflow-hidden`}>
        <div
          className="h-full rounded-sm transition-all duration-300"
          style={{ width: `${clamped}%`, backgroundColor: color }}
        />
      </div>
      <span className="font-mono text-[11px] font-medium text-slate-800 tabular-nums w-8 text-right">
        {clamped}%
      </span>
    </div>
  );
}
