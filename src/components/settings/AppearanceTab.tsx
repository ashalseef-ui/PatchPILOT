import { Check, Moon, RotateCcw, Sun } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext.tsx';
import {
  ACCENT_PRESETS,
  DENSITY_OPTIONS,
  getThemeMiniPreviewBackground,
  LAYOUT_OPTIONS,
  RADIUS_OPTIONS,
  THEME_PRESETS,
  type LayoutMode,
  type ThemePreset,
} from '../../theme/themeConfig.ts';

function ThemeMiniPreview({ preset }: { preset: ThemePreset }) {
  const { canvas, surface, border, accent, secondary, text } = preset.swatches;
  const isRail = preset.defaultLayout === 'rail-dock';
  const isTop = preset.defaultLayout === 'top-ribbon';
  const isDock = preset.defaultLayout === 'floating-dock';
  const isFrosted = preset.designStyle === 'frosted-glass';
  const isHighContrast = preset.designStyle === 'high-contrast';
  const isHud = preset.designStyle === 'technical-hud';
  const cardRadiusClass =
    preset.defaultRadius === 'soft'
      ? 'rounded-md'
      : preset.defaultRadius === 'sharp'
        ? 'rounded-none'
        : 'rounded-[3px]';
  const cardBorderWidth = isHighContrast ? 2 : 1;

  const previewBg = getThemeMiniPreviewBackground(preset.id);

  return (
    <div
      aria-hidden="true"
      className="relative h-20 w-full overflow-hidden rounded-md border p-2 flex flex-col gap-1.5"
      style={{
        backgroundColor: canvas,
        borderColor: border,
        borderWidth: cardBorderWidth,
        backgroundImage: previewBg.backgroundImage,
        backgroundSize: previewBg.backgroundSize,
      }}
    >
      {isTop && (
        <div
          className={`h-3 w-full ${cardRadiusClass} border flex items-center gap-1 px-1`}
          style={{
            backgroundColor: surface,
            borderColor: border,
            borderWidth: cardBorderWidth,
            backdropFilter: isFrosted ? 'blur(6px)' : undefined,
          }}
        >
          <span className="h-1.5 w-4 rounded-full" style={{ backgroundColor: accent }} />
          <span className="h-1 w-3 rounded-full opacity-40" style={{ backgroundColor: text }} />
          <span className="h-1 w-3 rounded-full opacity-40" style={{ backgroundColor: text }} />
        </div>
      )}

      <div className="flex-1 flex gap-1.5 min-h-0">
        {!isTop && !isDock && (
          <div
            className={`${isRail ? 'w-3' : 'w-8'} ${cardRadiusClass} border p-1 flex flex-col gap-1 shrink-0`}
            style={{
              backgroundColor: surface,
              borderColor: border,
              borderWidth: cardBorderWidth,
              backdropFilter: isFrosted ? 'blur(6px)' : undefined,
            }}
          >
            <span className="h-1.5 w-full rounded-[1px]" style={{ backgroundColor: accent }} />
            <span className="h-1 w-full rounded-[1px] opacity-30" style={{ backgroundColor: text }} />
            <span className="h-1 w-4/5 rounded-[1px] opacity-30" style={{ backgroundColor: text }} />
          </div>
        )}

        <div className="flex-1 flex flex-col gap-1.5 min-w-0">
          <div className="grid grid-cols-3 gap-1">
            {([
              { id: 'accent', color: accent, width: 'w-3/4' },
              { id: 'secondary', color: secondary, width: 'w-2/3' },
              { id: 'neutral', color: null, width: 'w-1/2 opacity-40' },
            ] as const).map((bar) => (
              <div
                key={bar.id}
                className={`h-5 ${cardRadiusClass} border p-1 flex items-end`}
                style={{
                  backgroundColor: surface,
                  borderColor: border,
                  borderWidth: cardBorderWidth,
                  backdropFilter: isFrosted ? 'blur(6px)' : undefined,
                  boxShadow: isFrosted ? 'inset 0 1px 0 rgba(255,255,255,0.45)' : undefined,
                }}
              >
                <span
                  className={`h-1 ${bar.width} rounded-full`}
                  style={{ backgroundColor: bar.color ?? text }}
                />
              </div>
            ))}
          </div>

          <div
            className={`flex-1 ${cardRadiusClass} border p-1.5 flex flex-col justify-between`}
            style={{
              backgroundColor: surface,
              borderColor: border,
              borderWidth: cardBorderWidth,
              backdropFilter: isFrosted ? 'blur(6px)' : undefined,
              boxShadow: isFrosted ? 'inset 0 1px 0 rgba(255,255,255,0.45)' : undefined,
            }}
          >
            <div className="flex items-center gap-1">
              {isHud ? (
                <>
                  <span className="h-1.5 w-5 border-t-2" style={{ borderColor: accent }} />
                  <span className="h-1 w-4 opacity-30" style={{ backgroundColor: text }} />
                </>
              ) : (
                <span className="h-1 w-1/2 rounded-full opacity-55" style={{ backgroundColor: text }} />
              )}
            </div>
            <span className="h-1 w-3/4 rounded-full opacity-25" style={{ backgroundColor: text }} />
          </div>
        </div>
      </div>

      {isDock && (
        <div
          className="absolute bottom-1.5 left-1/2 -translate-x-1/2 h-3.5 px-2 rounded-full border flex items-center gap-1"
          style={{
            backgroundColor: surface,
            borderColor: accent,
            backdropFilter: isFrosted ? 'blur(8px)' : undefined,
          }}
        >
          <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: accent }} />
          <span className="h-1.5 w-1.5 rounded-full opacity-40" style={{ backgroundColor: text }} />
          <span className="h-1.5 w-1.5 rounded-full opacity-40" style={{ backgroundColor: text }} />
        </div>
      )}
    </div>
  );
}

function LayoutWireframe({ id }: { id: LayoutMode }) {
  return (
    <div
      aria-hidden="true"
      className="h-12 w-full rounded border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] p-1.5 flex flex-col gap-1"
    >
      {id === 'top-ribbon' && (
        <div className="h-2.5 w-full rounded-[2px] bg-[var(--nw-accent-soft)] border border-[var(--nw-accent-border)]" />
      )}
      <div className="flex-1 flex gap-1 relative min-h-0">
        {id === 'sidebar' && (
          <div className="w-5 rounded-[2px] bg-[var(--nw-accent-soft)] border border-[var(--nw-accent-border)] shrink-0" />
        )}
        {id === 'rail-dock' && (
          <div className="w-2.5 rounded-[2px] bg-[var(--nw-accent-soft)] border border-[var(--nw-accent-border)] shrink-0" />
        )}
        <div className="flex-1 rounded-[2px] bg-[var(--pp-surface)] border border-[var(--pp-border-subtle)]" />
        {id === 'floating-dock' && (
          <div className="absolute bottom-1 left-1/2 -translate-x-1/2 h-2 w-12 rounded-full bg-[var(--nw-accent-soft)] border border-[var(--nw-accent-border)]" />
        )}
      </div>
    </div>
  );
}

export function AppearanceTab({
  onNotify,
}: {
  onNotify?: (msg: string) => void;
}) {
  const {
    theme,
    preset,
    resolvedAccent,
    setPreset,
    setLayout,
    setAccent,
    setDensity,
    setRadius,
    resetTheme,
  } = useTheme();

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-sm font-semibold text-[var(--pp-text)]">
            Appearance &amp; Layout
          </h2>
          <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
            Active preset: <strong className="text-[var(--pp-text)]">{preset.name}</strong> ({preset.colorMode === 'dark' ? 'Dark' : 'Light'} · {preset.designLabel}) · Changes apply immediately and save to this browser.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            resetTheme();
            onNotify?.('Appearance reset to default Nordic Daylight settings.');
          }}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-xs font-medium text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] hover:text-[var(--pp-text)] whitespace-nowrap"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Reset to defaults</span>
        </button>
      </div>

      {/* 1. Theme Presets */}
      <section className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 space-y-3">
        <div>
          <h3 className="font-display text-xs font-semibold uppercase tracking-wide text-[var(--pp-text-muted)]">
            Theme Presets
          </h3>
          <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
            Choose a visual preset tailored for your lighting environment. Switching a preset applies its recommended layout and geometry.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3">
          {THEME_PRESETS.map((item) => {
            const active = item.id === theme.presetId;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setPreset(item.id, { applyDefaults: true })}
                aria-pressed={active}
                className={`group rounded-lg border p-2.5 text-left transition-colors flex flex-col gap-2 ${
                  active
                    ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)]'
                    : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] hover:border-[var(--pp-border-strong)] hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                <ThemeMiniPreview preset={item} />
                <div className="space-y-1 flex-1 flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-display text-xs font-semibold text-[var(--pp-text)] truncate">
                        {item.name}
                      </span>
                      {active ? (
                        <Check
                          className="w-3.5 h-3.5 shrink-0"
                          style={{ color: 'var(--nw-accent-text)' }}
                        />
                      ) : item.colorMode === 'dark' ? (
                        <Moon className="w-3 h-3 shrink-0 text-[var(--pp-text-muted)]" />
                      ) : (
                        <Sun className="w-3 h-3 shrink-0 text-[var(--pp-text-muted)]" />
                      )}
                    </div>
                    <p className="text-[11px] leading-snug text-[var(--pp-text-muted)] mt-1">
                      {item.tagline}
                    </p>
                  </div>
                  <div className="pt-1.5 flex items-center justify-between gap-2 text-[10px] font-mono text-[var(--pp-text-muted)]">
                    <span className="truncate">
                      {item.colorMode === 'dark' ? 'Dark' : 'Light'} · {item.designLabel}
                    </span>
                    <span className="inline-flex items-center gap-1 shrink-0">
                      <span
                        className="h-2 w-2 rounded-full"
                        style={{ backgroundColor: item.defaultAccent }}
                      />
                      <span>{item.defaultAccentLabel}</span>
                    </span>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* 2. Layout Shell Modes */}
      <section className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 space-y-3">
        <div>
          <h3 className="font-display text-xs font-semibold uppercase tracking-wide text-[var(--pp-text-muted)]">
            Layout Shell
          </h3>
          <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
            Switch navigation placement independently of the active color theme.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {LAYOUT_OPTIONS.map((opt) => {
            const active = opt.id === theme.layout;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLayout(opt.id)}
                aria-pressed={active}
                className={`rounded-lg border p-3 text-left transition-colors space-y-2 ${
                  active
                    ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)]'
                    : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] hover:border-[var(--pp-border-strong)] hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                <LayoutWireframe id={opt.id} />
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--pp-text)]">
                      {opt.label}
                    </span>
                    {active && (
                      <Check
                        className="w-3.5 h-3.5 shrink-0"
                        style={{ color: 'var(--nw-accent-text)' }}
                      />
                    )}
                  </div>
                  <p className="text-[11px] text-[var(--pp-text-muted)] mt-0.5">
                    {opt.description}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* 3. Accent Color Override */}
      <section className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-xs font-semibold uppercase tracking-wide text-[var(--pp-text-muted)]">
              Accent Color
            </h3>
            <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
              Override highlights, active indicators, and primary actions across the console.
            </p>
          </div>
          <span className="font-mono text-[11px] text-[var(--pp-text-muted)] tabular-nums inline-flex items-center gap-1.5">
            <span
              className="h-2.5 w-2.5 rounded-full border border-[var(--pp-border)]"
              style={{ backgroundColor: resolvedAccent }}
            />
            {resolvedAccent.toUpperCase()}
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
          {ACCENT_PRESETS.map((swatch) => {
            const active = theme.accent === swatch.id;
            const hex = swatch.hex ?? preset.defaultAccent;
            return (
              <button
                key={swatch.id}
                type="button"
                onClick={() => setAccent(swatch.id)}
                aria-pressed={active}
                className={`flex items-center gap-2 px-2.5 py-2 rounded-md border text-left transition-colors ${
                  active
                    ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)] text-[var(--pp-text)]'
                    : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                }`}
              >
                <span
                  aria-hidden="true"
                  className="h-4 w-4 rounded-full border border-black/10 shrink-0 flex items-center justify-center"
                  style={{ backgroundColor: hex }}
                >
                  {active && (
                    <span className="h-1.5 w-1.5 rounded-full bg-white shadow-sm" />
                  )}
                </span>
                <span className="text-[11px] font-medium truncate">{swatch.label}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* 4. Density & Corner Geometry */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 space-y-3">
          <div>
            <h3 className="font-display text-xs font-semibold uppercase tracking-wide text-[var(--pp-text-muted)]">
              Information Density
            </h3>
            <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
              Adjust padding across tables, navigation items, and workspace containers.
            </p>
          </div>
          <div className="grid grid-cols-3 gap-2">
            {DENSITY_OPTIONS.map((opt) => {
              const active = theme.density === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setDensity(opt.id)}
                  aria-pressed={active}
                  className={`rounded-md border px-3 py-2 text-left transition-colors ${
                    active
                      ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)]'
                      : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] hover:bg-[var(--pp-surface-hover)]'
                  }`}
                >
                  <div className="text-xs font-semibold text-[var(--pp-text)]">{opt.label}</div>
                  <div className="text-[11px] text-[var(--pp-text-muted)] mt-0.5">
                    {opt.description}
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        <section className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-4 space-y-3">
          <div>
            <h3 className="font-display text-xs font-semibold uppercase tracking-wide text-[var(--pp-text-muted)]">
              Corner Geometry
            </h3>
            <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">
              Control corner roundness for cards, controls, inputs, and dialogs.
            </p>
          </div>
          <div className="grid grid-cols-3 gap-2">
            {RADIUS_OPTIONS.map((opt) => {
              const active = theme.radius === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setRadius(opt.id)}
                  aria-pressed={active}
                  className={`rounded-md border px-3 py-2 text-left transition-colors ${
                    active
                      ? 'border-[var(--nw-accent)] bg-[var(--nw-accent-soft)]'
                      : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] hover:bg-[var(--pp-surface-hover)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-[var(--pp-text)]">{opt.label}</span>
                    <span
                      aria-hidden="true"
                      className="h-3.5 w-3.5 border-2 border-[var(--nw-accent)]"
                      style={{
                        borderRadius: opt.id === 'sharp' ? '1px' : opt.id === 'crisp' ? '4px' : '9999px',
                      }}
                    />
                  </div>
                  <div className="text-[11px] text-[var(--pp-text-muted)] mt-0.5">
                    {opt.description}
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}
