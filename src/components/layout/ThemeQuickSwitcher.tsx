import { Check, LayoutPanelLeft, Moon, Palette, PanelLeftClose, PanelTop, RectangleHorizontal, Sliders, Sun } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useTheme } from '../../theme/ThemeContext.tsx';
import { ACCENT_PRESETS, LAYOUT_OPTIONS, THEME_PRESETS, type LayoutMode } from '../../theme/themeConfig.ts';

function LayoutMiniIcon({ id }: { id: LayoutMode }) {
  if (id === 'sidebar') return <LayoutPanelLeft className="w-3.5 h-3.5 shrink-0" />;
  if (id === 'rail-dock') return <PanelLeftClose className="w-3.5 h-3.5 shrink-0" />;
  if (id === 'top-ribbon') return <PanelTop className="w-3.5 h-3.5 shrink-0" />;
  return <RectangleHorizontal className="w-3.5 h-3.5 shrink-0" />;
}

export function ThemeQuickSwitcher({
  onOpenAppearance,
}: {
  onOpenAppearance: () => void;
}) {
  const { theme, preset, setPreset, setLayout, setAccent } = useTheme();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, [open]);

  return (
    <div ref={rootRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-haspopup="menu"
        aria-label="Theme and layout options"
        title={`Theme: ${preset.name}`}
        className="inline-flex items-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 transition-colors text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
      >
        <Palette className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--nw-accent-text)' }} />
        <span className="hidden xl:inline">Theme</span>
      </button>

      {open && (
        <div
          role="dialog"
          aria-label="Quick theme and layout switcher"
          className="fixed right-3 top-13 sm:absolute sm:right-0 sm:top-full sm:mt-2 z-[60] w-[min(296px,calc(100vw-24px))] rounded-xl border border-[var(--pp-border)] bg-[var(--pp-surface-elevated)] p-3 text-xs shadow-xl space-y-3"
        >
          <div className="flex items-center justify-between border-b border-[var(--pp-border-subtle)] pb-2">
            <div>
              <div className="font-display text-xs font-semibold text-[var(--pp-text)]">
                Appearance
              </div>
              <div className="text-[11px] text-[var(--pp-text-muted)] truncate">
                {preset.name} · {preset.designLabel}
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onOpenAppearance();
              }}
              className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium text-[var(--nw-accent-text)] hover:bg-[var(--nw-accent-soft)] whitespace-nowrap"
            >
              <Sliders className="w-3 h-3" />
              <span>All options</span>
            </button>
          </div>

          <div className="space-y-1.5">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--pp-text-muted)]">
              Theme preset
            </div>
            <div className="space-y-1 max-h-64 overflow-y-auto pr-0.5">
              {THEME_PRESETS.map((item) => {
                const active = item.id === theme.presetId;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setPreset(item.id, { applyDefaults: true })}
                    title={`${item.name} — ${item.designLabel}`}
                    className={`w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-md border text-left transition-colors ${
                      active
                        ? 'border-[var(--nw-accent-border)] bg-[var(--nw-accent-soft)] text-[var(--pp-text)]'
                        : 'border-transparent hover:bg-[var(--pp-surface-hover)] text-[var(--pp-text-secondary)]'
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <span
                        aria-hidden="true"
                        className="flex h-4 w-7 overflow-hidden rounded-sm border shrink-0"
                        style={{
                          backgroundColor: item.swatches.canvas,
                          borderColor: item.swatches.border,
                        }}
                      >
                        <span
                          className="h-full w-3.5"
                          style={{ backgroundColor: item.swatches.surface }}
                        />
                        <span
                          className="h-full w-3.5"
                          style={{ backgroundColor: item.swatches.accent }}
                        />
                      </span>
                      <span className="min-w-0">
                        <span className="font-medium truncate block leading-tight">{item.name}</span>
                        <span className="text-[10px] text-[var(--pp-text-muted)] truncate block leading-tight">
                          {item.designLabel}
                        </span>
                      </span>
                    </span>
                    <span className="flex items-center gap-1 shrink-0 text-[var(--pp-text-muted)]">
                      {item.colorMode === 'dark' ? (
                        <Moon className="w-3 h-3" aria-label="Dark mode" />
                      ) : (
                        <Sun className="w-3 h-3" aria-label="Light mode" />
                      )}
                      {active && (
                        <Check className="w-3.5 h-3.5" style={{ color: 'var(--nw-accent-text)' }} />
                      )}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--pp-text-muted)]">
              Layout shell
            </div>
            <div className="grid grid-cols-2 gap-1">
              {LAYOUT_OPTIONS.map((opt) => {
                const active = opt.id === theme.layout;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setLayout(opt.id)}
                    className={`flex items-center gap-1.5 px-2 py-1.5 rounded-md border text-[11px] font-medium whitespace-nowrap transition-colors ${
                      active
                        ? 'border-[var(--nw-accent-border)] bg-[var(--nw-accent-soft)] text-[var(--nw-accent-text)]'
                        : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                    }`}
                  >
                    <LayoutMiniIcon id={opt.id} />
                    <span className="truncate">{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[var(--pp-text-muted)]">
              Accent color
            </div>
            <div className="flex items-center flex-wrap gap-1.5">
              {ACCENT_PRESETS.map((swatch) => {
                const active = theme.accent === swatch.id;
                const displayColor = swatch.hex ?? preset.defaultAccent;
                return (
                  <button
                    key={swatch.id}
                    type="button"
                    onClick={() => setAccent(swatch.id)}
                    title={swatch.label}
                    aria-label={`Accent: ${swatch.label}`}
                    aria-pressed={active}
                    className={`h-6 w-6 rounded-full border-2 flex items-center justify-center transition-transform ${
                      active ? 'scale-110' : 'hover:scale-105'
                    }`}
                    style={{
                      backgroundColor: displayColor,
                      borderColor: active ? 'var(--pp-text)' : 'transparent',
                    }}
                  >
                    {swatch.hex === null && (
                      <span
                        className="h-2 w-2 rounded-full border border-white/80"
                        style={{ backgroundColor: preset.swatches.surface }}
                      />
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
