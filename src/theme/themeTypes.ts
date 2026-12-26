export type ConceptThemePresetId =
  | 'obsidian-emerald'
  | 'spatial-glass'
  | 'swiss-editorial'
  | 'aurora-glass'
  | 'high-contrast'
  | 'twilight-slate';

export type ThemePresetId =
  | 'tactical-amber'
  | 'nordic-daylight'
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
