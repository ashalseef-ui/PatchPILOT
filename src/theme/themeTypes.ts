export type ConceptThemePresetId =
  | 'bento-aurora'
  | 'obsidian-emerald'
  | 'action-daylight'
  | 'spatial-glass'
  | 'swiss-editorial'
  | 'spotlight-console'
  | 'aurora-glass'
  | 'high-contrast'
  | 'twilight-slate'
  | 'monochrome-ink'
  | 'blueprint-grid';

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
