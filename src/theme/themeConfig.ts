import {
  CONCEPT_THEME_PRESETS,
  getConceptMiniPreviewBackground,
  type ConceptThemePresetId,
} from './conceptThemes.ts';

export type ThemePresetId =
  | 'studio-obsidian'
  | 'tactical-amber'
  | 'nordic-daylight'
  | 'spatial-atlas'
  | 'prism-pulse'
  | ConceptThemePresetId;

export type LayoutMode = 'sidebar' | 'rail-dock' | 'top-ribbon' | 'floating-dock';

export type DensityMode = 'compact' | 'balanced' | 'spacious';

export type RadiusMode = 'sharp' | 'crisp' | 'soft';

export type ColorMode = 'dark' | 'light';

export type DesignStyle =
  | 'workbench'
  | 'frosted-glass'
  | 'editorial'
  | 'technical-hud'
  | 'high-contrast'
  | 'layered-slate';

export interface ThemePreset {
  id: ThemePresetId;
  name: string;
  colorMode: ColorMode;
  designStyle: DesignStyle;
  designLabel: string;
  tagline: string;
  defaultLayout: LayoutMode;
  defaultRadius: RadiusMode;
  defaultAccent: string;
  defaultAccentLabel: string;
  swatches: {
    canvas: string;
    surface: string;
    border: string;
    accent: string;
    secondary: string;
    text: string;
  };
}

export interface LayoutOption {
  id: LayoutMode;
  label: string;
  description: string;
}

export interface AccentPreset {
  id: string;
  label: string;
  hex: string | null;
}

export interface DensityOption {
  id: DensityMode;
  label: string;
  description: string;
}

export interface RadiusOption {
  id: RadiusMode;
  label: string;
  description: string;
}

export interface ThemeState {
  presetId: ThemePresetId;
  layout: LayoutMode;
  accent: string;
  density: DensityMode;
  radius: RadiusMode;
}

export const THEME_PRESETS: ThemePreset[] = [
  {
    id: 'studio-obsidian',
    name: 'Obsidian Classic',
    colorMode: 'dark',
    designStyle: 'workbench',
    designLabel: 'Graphite Workbench',
    tagline: 'High-contrast dark graphite workbench with precision emerald highlights.',
    defaultLayout: 'sidebar',
    defaultRadius: 'crisp',
    defaultAccent: '#10b981',
    defaultAccentLabel: 'Emerald',
    swatches: {
      canvas: '#0f1216',
      surface: '#161b22',
      border: '#27303c',
      accent: '#10b981',
      secondary: '#34d399',
      text: '#f1f5f9',
    },
  },
  {
    id: 'tactical-amber',
    name: 'Tactical NOC',
    colorMode: 'dark',
    designStyle: 'technical-hud',
    designLabel: 'Tactical HUD',
    tagline: 'Matte carbon canvas with fine grid hairlines, boxed HUD tabs, and sharp 2px edges.',
    defaultLayout: 'rail-dock',
    defaultRadius: 'sharp',
    defaultAccent: '#f59e0b',
    defaultAccentLabel: 'Amber',
    swatches: {
      canvas: '#0d0f11',
      surface: '#14171b',
      border: '#262b33',
      accent: '#f59e0b',
      secondary: '#38bdf8',
      text: '#f3f4f6',
    },
  },
  {
    id: 'nordic-daylight',
    name: 'Nordic Daylight',
    colorMode: 'light',
    designStyle: 'workbench',
    designLabel: 'Daylight Studio',
    tagline: 'Alabaster studio paper with white hairline cards and cobalt-blue precision.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'crisp',
    defaultAccent: '#2563eb',
    defaultAccentLabel: 'Cobalt',
    swatches: {
      canvas: '#f5f6f8',
      surface: '#ffffff',
      border: '#e2e8f0',
      accent: '#2563eb',
      secondary: '#10b981',
      text: '#0f172a',
    },
  },
  {
    id: 'spatial-atlas',
    name: 'Spatial Midnight',
    colorMode: 'dark',
    designStyle: 'frosted-glass',
    designLabel: 'Midnight Glass',
    tagline: 'Deep midnight indigo atmosphere with frosted glass panels and bioluminescent teal.',
    defaultLayout: 'floating-dock',
    defaultRadius: 'soft',
    defaultAccent: '#14f1d9',
    defaultAccentLabel: 'Bioluminescent',
    swatches: {
      canvas: '#070b1a',
      surface: '#11182d',
      border: '#253257',
      accent: '#14f1d9',
      secondary: '#60a5fa',
      text: '#ecfeff',
    },
  },
  {
    id: 'prism-pulse',
    name: 'Prism Pulse',
    colorMode: 'light',
    designStyle: 'layered-slate',
    designLabel: 'Luminous Elevation',
    tagline: 'Luminous light canvas with daylight cards, elevated pill tabs, and vivid violet-cyan accents.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'soft',
    defaultAccent: '#7c3aed',
    defaultAccentLabel: 'Electric Violet',
    swatches: {
      canvas: '#f5f4fb',
      surface: '#ffffff',
      border: '#e5e2f3',
      accent: '#7c3aed',
      secondary: '#06b6d4',
      text: '#1e1b4b',
    },
  },
  ...CONCEPT_THEME_PRESETS,
];

export const LAYOUT_OPTIONS: LayoutOption[] = [
  {
    id: 'sidebar',
    label: 'Full Sidebar',
    description: '224px vertical rail with labels and live counts.',
  },
  {
    id: 'rail-dock',
    label: 'Slim Icon Rail',
    description: 'Compact 64px rail for maximum table width.',
  },
  {
    id: 'top-ribbon',
    label: 'Top Ribbon',
    description: 'Single-row horizontal navigation along the top.',
  },
  {
    id: 'floating-dock',
    label: 'Floating Dock',
    description: 'Centered frosted glass dock pinned at the bottom.',
  },
];

export const ACCENT_PRESETS: AccentPreset[] = [
  { id: 'theme-default', label: 'Theme Native', hex: null },
  { id: '#10b981', label: 'Emerald', hex: '#10b981' },
  { id: '#f59e0b', label: 'Amber', hex: '#f59e0b' },
  { id: '#2563eb', label: 'Cobalt', hex: '#2563eb' },
  { id: '#14f1d9', label: 'Bioluminescent Teal', hex: '#14f1d9' },
  { id: '#7c3aed', label: 'Electric Violet', hex: '#7c3aed' },
  { id: '#f43f5e', label: 'Prism Coral', hex: '#f43f5e' },
  { id: '#ef4444', label: 'Signal Red', hex: '#ef4444' },
];

export const DENSITY_OPTIONS: DensityOption[] = [
  { id: 'compact', label: 'Compact', description: 'Tighter padding for dense operations.' },
  { id: 'balanced', label: 'Balanced', description: 'Default spacing for everyday review.' },
  { id: 'spacious', label: 'Spacious', description: 'Extra breathing room across panels.' },
];

export const RADIUS_OPTIONS: RadiusOption[] = [
  { id: 'sharp', label: 'Sharp', description: '0px / 2px technical edges.' },
  { id: 'crisp', label: 'Crisp', description: '6px / 8px modern corners.' },
  { id: 'soft', label: 'Soft', description: '12px / 16px rounded geometry.' },
];

export const THEME_STORAGE_KEYS = {
  preset: 'seefscan-theme-preset',
  colorMode: 'seefscan-theme',
  layout: 'seefscan-layout-mode',
  accent: 'seefscan-accent',
  density: 'seefscan-density',
  radius: 'seefscan-radius',
} as const;

export const LEGACY_THEME_STORAGE_KEYS = {
  preset: 'netwatch-theme-preset',
  colorMode: 'netwatch-theme',
  layout: 'netwatch-layout-mode',
  accent: 'netwatch-accent',
  density: 'netwatch-density',
  radius: 'netwatch-radius',
} as const;

export const DEFAULT_THEME_STATE: ThemeState = {
  presetId: 'nordic-daylight',
  layout: 'sidebar',
  accent: 'theme-default',
  density: 'balanced',
  radius: 'crisp',
};

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

const VALID_PRESET_IDS = new Set<string>(THEME_PRESETS.map((p) => p.id));
const VALID_LAYOUTS = new Set<string>(LAYOUT_OPTIONS.map((l) => l.id));
const VALID_DENSITIES = new Set<string>(DENSITY_OPTIONS.map((d) => d.id));
const VALID_RADIUS = new Set<string>(RADIUS_OPTIONS.map((r) => r.id));
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

export function getThemePreset(id: ThemePresetId): ThemePreset {
  return THEME_PRESETS.find((p) => p.id === id) ?? THEME_PRESETS[2];
}

export function getThemeMiniPreviewBackground(id: ThemePresetId): {
  backgroundImage?: string;
  backgroundSize?: string;
} {
  const conceptBg = getConceptMiniPreviewBackground(id);
  if (conceptBg.backgroundImage) return conceptBg;

  switch (id) {
    case 'tactical-amber':
      return {
        backgroundImage:
          'linear-gradient(to right, rgba(255,255,255,0.05) 1px, transparent 1px), linear-gradient(to bottom, rgba(255,255,255,0.05) 1px, transparent 1px)',
        backgroundSize: '12px 12px',
      };
    case 'spatial-atlas':
      return {
        backgroundImage:
          'radial-gradient(circle at 18% 12%, rgba(20,241,217,0.22), transparent 60%), radial-gradient(circle at 86% 24%, rgba(79,70,229,0.28), transparent 65%)',
      };
    case 'prism-pulse':
      return {
        backgroundImage:
          'radial-gradient(circle at 14% 0%, rgba(124,58,237,0.2), transparent 60%), radial-gradient(circle at 88% 10%, rgba(6,182,212,0.18), transparent 58%)',
      };
    default:
      return {};
  }
}

export function resolveAccentHex(state: Pick<ThemeState, 'presetId' | 'accent'>): string {
  if (state.accent !== 'theme-default' && HEX_COLOR_RE.test(state.accent)) {
    return state.accent.toLowerCase();
  }
  return getThemePreset(state.presetId).defaultAccent;
}

function relativeLuminance(hex: string): number {
  const clean = hex.replace('#', '');
  const toLinear = (offset: number) => {
    const c = parseInt(clean.slice(offset, offset + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  const r = toLinear(0);
  const g = toLinear(2);
  const b = toLinear(4);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/**
 * Returns WCAG-safe foreground text color for solid accent fills (buttons, active dots).
 */
export function getAccessibleAccentFg(hex: string): string {
  if (!HEX_COLOR_RE.test(hex)) return '#ffffff';
  const lum = relativeLuminance(hex);
  const contrastWithWhite = (1.0 + 0.05) / (lum + 0.05);
  const contrastWithDark = (lum + 0.05) / (0.015 + 0.05);
  return contrastWithDark >= contrastWithWhite ? '#061114' : '#ffffff';
}

function shiftHex(hex: string, factor: number): string {
  if (!HEX_COLOR_RE.test(hex)) return hex;
  const clean = hex.replace('#', '');
  const clamp = (n: number) => Math.max(0, Math.min(255, Math.round(n)));
  const r = clamp(parseInt(clean.slice(0, 2), 16) * factor);
  const g = clamp(parseInt(clean.slice(2, 4), 16) * factor);
  const b = clamp(parseInt(clean.slice(4, 6), 16) * factor);
  return `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`;
}

export function getAccentHoverHex(hex: string, isDark: boolean): string {
  return shiftHex(hex, isDark ? 1.12 : 0.88);
}

/**
 * Reads a preference from `seefscan-*` with automatic one-way migration fallback
 * from legacy `netwatch-*` keys.
 */
function readWithMigration(
  storage: StorageLike,
  key: keyof typeof THEME_STORAGE_KEYS
): string | null {
  const currentKey = THEME_STORAGE_KEYS[key];
  const current = storage.getItem(currentKey);
  if (current !== null && current !== '') return current;
  const legacy = storage.getItem(LEGACY_THEME_STORAGE_KEYS[key]);
  if (legacy !== null && legacy !== '') {
    try {
      storage.setItem(currentKey, legacy);
    } catch {
      // Ignore quota or privacy errors during migration write
    }
    return legacy;
  }
  return null;
}

export function loadThemeState(storage?: StorageLike | null): ThemeState {
  if (!storage) return { ...DEFAULT_THEME_STATE };
  try {
    const rawPreset = readWithMigration(storage, 'preset');
    const rawColorMode = readWithMigration(storage, 'colorMode');
    const rawLayout = readWithMigration(storage, 'layout');
    const rawAccent = readWithMigration(storage, 'accent');
    const rawDensity = readWithMigration(storage, 'density');
    const rawRadius = readWithMigration(storage, 'radius');

    let presetId: ThemePresetId = DEFAULT_THEME_STATE.presetId;
    if (rawPreset && VALID_PRESET_IDS.has(rawPreset)) {
      presetId = rawPreset as ThemePresetId;
    } else if (rawColorMode === 'dark') {
      presetId = 'studio-obsidian';
    } else if (rawColorMode === 'light') {
      presetId = 'nordic-daylight';
    }

    const layout: LayoutMode =
      rawLayout && VALID_LAYOUTS.has(rawLayout)
        ? (rawLayout as LayoutMode)
        : DEFAULT_THEME_STATE.layout;

    const accent =
      rawAccent && (rawAccent === 'theme-default' || HEX_COLOR_RE.test(rawAccent))
        ? rawAccent === 'theme-default'
          ? 'theme-default'
          : rawAccent.toLowerCase()
        : DEFAULT_THEME_STATE.accent;

    const density: DensityMode =
      rawDensity && VALID_DENSITIES.has(rawDensity)
        ? (rawDensity as DensityMode)
        : DEFAULT_THEME_STATE.density;

    const radius: RadiusMode =
      rawRadius && VALID_RADIUS.has(rawRadius)
        ? (rawRadius as RadiusMode)
        : DEFAULT_THEME_STATE.radius;

    return { presetId, layout, accent, density, radius };
  } catch {
    return { ...DEFAULT_THEME_STATE };
  }
}

export function saveThemeState(state: ThemeState, storage?: StorageLike | null): void {
  if (!storage) return;
  const preset = getThemePreset(state.presetId);
  try {
    storage.setItem(THEME_STORAGE_KEYS.preset, state.presetId);
    storage.setItem(THEME_STORAGE_KEYS.colorMode, preset.colorMode);
    storage.setItem(THEME_STORAGE_KEYS.layout, state.layout);
    storage.setItem(THEME_STORAGE_KEYS.accent, state.accent);
    storage.setItem(THEME_STORAGE_KEYS.density, state.density);
    storage.setItem(THEME_STORAGE_KEYS.radius, state.radius);
  } catch {
    // Ignore storage write failures (private browsing / quota)
  }
}

export function applyThemeToDocument(state: ThemeState, doc?: Document): void {
  const targetDoc = doc ?? (typeof document !== 'undefined' ? document : undefined);
  if (!targetDoc) return;

  const root = targetDoc.documentElement;
  const preset = getThemePreset(state.presetId);
  const isDark = preset.colorMode === 'dark';
  const accentHex = resolveAccentHex(state);
  const accentFg = getAccessibleAccentFg(accentHex);
  const accentHover = getAccentHoverHex(accentHex, isDark);

  root.classList.toggle('dark', isDark);
  root.setAttribute('data-ui-theme', preset.id);
  root.setAttribute('data-design-style', preset.designStyle);
  root.setAttribute('data-layout', state.layout);
  root.setAttribute('data-density', state.density);
  root.setAttribute('data-radius', state.radius);

  root.style.setProperty('--nw-accent', accentHex);
  root.style.setProperty('--nw-accent-fg', accentFg);
  root.style.setProperty('--nw-accent-hover', accentHover);
  root.style.setProperty('--nw-accent-soft', isDark ? `color-mix(in srgb, ${accentHex} 16%, transparent)` : `color-mix(in srgb, ${accentHex} 11%, transparent)`);
  root.style.setProperty('--nw-accent-border', isDark ? `color-mix(in srgb, ${accentHex} 40%, transparent)` : `color-mix(in srgb, ${accentHex} 32%, transparent)`);
  root.style.setProperty(
    '--nw-accent-text',
    isDark
      ? `color-mix(in srgb, ${accentHex} 76%, #ffffff)`
      : relativeLuminance(accentHex) > 0.35
        ? `color-mix(in srgb, ${accentHex} 62%, #0f172a)`
        : accentHex
  );
}

export function initThemeBeforeRender(): ThemeState {
  const storage = typeof window !== 'undefined' ? window.localStorage : null;
  const state = loadThemeState(storage);
  applyThemeToDocument(state);
  return state;
}
