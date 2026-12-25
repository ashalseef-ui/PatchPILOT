import type { DesignStyle, ThemePreset } from './themeConfig.ts';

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

export type ConceptThemePreset = Omit<ThemePreset, 'id'> & {
  id: ConceptThemePresetId;
  designStyle: DesignStyle;
  designLabel: string;
};

/**
 * Curated PatchPilot visual design themes combining distinct surface materials,
 * borders, tab treatments, shadows, and typography with tailored palettes.
 */
export const CONCEPT_THEME_PRESETS: ConceptThemePreset[] = [
  {
    id: 'aurora-glass',
    name: 'Aurora Glass',
    colorMode: 'light',
    designStyle: 'frosted-glass',
    designLabel: 'Light Frosted',
    tagline: 'Luminous frosted-glass cards over a mint, sky, and lavender wash with floating dock.',
    defaultLayout: 'floating-dock',
    defaultRadius: 'soft',
    defaultAccent: '#0369a1',
    defaultAccentLabel: 'Aurora Azure',
    swatches: {
      canvas: '#eaf2fb',
      surface: 'rgba(255, 255, 255, 0.78)',
      border: '#cbdcf0',
      accent: '#0369a1',
      secondary: '#0d9488',
      text: '#0f172a',
    },
  },
  {
    id: 'high-contrast',
    name: 'High-Contrast Studio',
    colorMode: 'light',
    designStyle: 'high-contrast',
    designLabel: '2px Crisp Solid',
    tagline: 'Zero-blur bright-room accessibility design with bold 2px frames and solid active tabs.',
    defaultLayout: 'sidebar',
    defaultRadius: 'sharp',
    defaultAccent: '#1d4ed8',
    defaultAccentLabel: 'Bold Cobalt',
    swatches: {
      canvas: '#eef2f6',
      surface: '#ffffff',
      border: '#1e293b',
      accent: '#1d4ed8',
      secondary: '#0f172a',
      text: '#020617',
    },
  },
  {
    id: 'twilight-slate',
    name: 'Twilight Slate',
    colorMode: 'dark',
    designStyle: 'layered-slate',
    designLabel: 'Low-Glare Slate',
    tagline: 'Soft mid-slate surfaces with inset rim highlights to cut glare during long NOC shifts.',
    defaultLayout: 'rail-dock',
    defaultRadius: 'crisp',
    defaultAccent: '#38bdf8',
    defaultAccentLabel: 'Soft Sky',
    swatches: {
      canvas: '#151a24',
      surface: '#1f2736',
      border: '#33415a',
      accent: '#38bdf8',
      secondary: '#34d399',
      text: '#f1f5f9',
    },
  },
  {
    id: 'monochrome-ink',
    name: 'Monochrome Focus',
    colorMode: 'light',
    designStyle: 'editorial',
    designLabel: 'Ink & Paper',
    tagline: 'Achromatic ink-on-paper layout so only real alerts and critical CVEs show color.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'sharp',
    defaultAccent: '#18181b',
    defaultAccentLabel: 'Carbon Ink',
    swatches: {
      canvas: '#f6f6f5',
      surface: '#ffffff',
      border: '#d4d4d8',
      accent: '#18181b',
      secondary: '#52525b',
      text: '#09090b',
    },
  },
  {
    id: 'blueprint-grid',
    name: 'Blueprint Telemetry',
    colorMode: 'dark',
    designStyle: 'technical-hud',
    designLabel: 'CAD Blueprint',
    tagline: 'Prussian-blue engineering grid with boxed instrument tabs and tabular HUD headings.',
    defaultLayout: 'rail-dock',
    defaultRadius: 'sharp',
    defaultAccent: '#22d3ee',
    defaultAccentLabel: 'Cyan Plot',
    swatches: {
      canvas: '#081426',
      surface: '#0e1e36',
      border: '#244675',
      accent: '#22d3ee',
      secondary: '#60a5fa',
      text: '#ecfeff',
    },
  },
  {
    id: 'bento-aurora',
    name: 'Bento Aurora',
    colorMode: 'dark',
    designStyle: 'layered-slate',
    designLabel: 'Bento Depth',
    tagline: 'Deep obsidian-navy canvas with layered translucent panels and cobalt-emerald washes.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'soft',
    defaultAccent: '#3b82f6',
    defaultAccentLabel: 'Aurora Cobalt',
    swatches: {
      canvas: '#070b16',
      surface: '#0f172a',
      border: '#24324c',
      accent: '#3b82f6',
      secondary: '#10b981',
      text: '#f8fafc',
    },
  },
  {
    id: 'obsidian-emerald',
    name: 'Obsidian Emerald',
    colorMode: 'dark',
    designStyle: 'workbench',
    designLabel: 'Compact Rail',
    tagline: 'Graphite-carbon workbench with slim icon rail and crisp emerald highlights.',
    defaultLayout: 'rail-dock',
    defaultRadius: 'crisp',
    defaultAccent: '#10b981',
    defaultAccentLabel: 'Emerald',
    swatches: {
      canvas: '#0b0e12',
      surface: '#12171e',
      border: '#252e3a',
      accent: '#10b981',
      secondary: '#38bdf8',
      text: '#f1f5f9',
    },
  },
  {
    id: 'action-daylight',
    name: 'Action Daylight',
    colorMode: 'light',
    designStyle: 'layered-slate',
    designLabel: 'Soft Elevation',
    tagline: 'Airy alabaster canvas with soft cobalt-mint wash and elevated pill-tray tabs.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'soft',
    defaultAccent: '#2563eb',
    defaultAccentLabel: 'Royal Cobalt',
    swatches: {
      canvas: '#f4f6fb',
      surface: '#ffffff',
      border: '#e2e8f0',
      accent: '#2563eb',
      secondary: '#10b981',
      text: '#0f172a',
    },
  },
  {
    id: 'spatial-glass',
    name: 'Spatial Glass',
    colorMode: 'dark',
    designStyle: 'frosted-glass',
    designLabel: 'Dark Frosted',
    tagline: 'Midnight dot-grid atmosphere with frosted glass panels and segmented glass tabs.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'soft',
    defaultAccent: '#38bdf8',
    defaultAccentLabel: 'Sky Glass',
    swatches: {
      canvas: '#060a14',
      surface: '#0e1628',
      border: '#243352',
      accent: '#38bdf8',
      secondary: '#10b981',
      text: '#f0f9ff',
    },
  },
  {
    id: 'swiss-editorial',
    name: 'Swiss Editorial',
    colorMode: 'light',
    designStyle: 'editorial',
    designLabel: 'Flat Hairline',
    tagline: 'Gallery-crisp white canvas with zero drop shadows, razor hairlines, and sharp edges.',
    defaultLayout: 'top-ribbon',
    defaultRadius: 'sharp',
    defaultAccent: '#2563eb',
    defaultAccentLabel: 'Swiss Cobalt',
    swatches: {
      canvas: '#fafafa',
      surface: '#ffffff',
      border: '#e4e4e7',
      accent: '#2563eb',
      secondary: '#09090b',
      text: '#09090b',
    },
  },
  {
    id: 'spotlight-console',
    name: 'Spotlight Console',
    colorMode: 'dark',
    designStyle: 'layered-slate',
    designLabel: 'Halo Dock',
    tagline: 'Warm charcoal slate with indigo-emerald halo and floating frosted dock.',
    defaultLayout: 'floating-dock',
    defaultRadius: 'soft',
    defaultAccent: '#6366f1',
    defaultAccentLabel: 'Indigo Pulse',
    swatches: {
      canvas: '#0d0f14',
      surface: '#151922',
      border: '#2b3140',
      accent: '#6366f1',
      secondary: '#10b981',
      text: '#f8fafc',
    },
  },
];

export function getConceptMiniPreviewBackground(id: string): {
  backgroundImage?: string;
  backgroundSize?: string;
} {
  switch (id) {
    case 'aurora-glass':
      return {
        backgroundImage:
          'radial-gradient(circle at 12% 8%, rgba(56,189,248,0.42), transparent 58%), radial-gradient(circle at 86% 14%, rgba(45,212,191,0.34), transparent 55%), radial-gradient(circle at 52% 95%, rgba(167,139,250,0.32), transparent 62%)',
      };
    case 'high-contrast':
      return {
        backgroundImage:
          'repeating-linear-gradient(0deg, rgba(15,23,42,0.03) 0 1px, transparent 1px 10px)',
      };
    case 'twilight-slate':
      return {
        backgroundImage:
          'radial-gradient(circle at 18% 0%, rgba(56,189,248,0.18), transparent 62%), radial-gradient(circle at 85% 95%, rgba(52,211,153,0.14), transparent 60%)',
      };
    case 'monochrome-ink':
      return {
        backgroundImage:
          'linear-gradient(to right, rgba(24,24,27,0.05) 1px, transparent 1px)',
        backgroundSize: '14px 14px',
      };
    case 'blueprint-grid':
      return {
        backgroundImage:
          'linear-gradient(to right, rgba(34,211,238,0.12) 1px, transparent 1px), linear-gradient(to bottom, rgba(34,211,238,0.12) 1px, transparent 1px)',
        backgroundSize: '10px 10px',
      };
    case 'bento-aurora':
      return {
        backgroundImage:
          'radial-gradient(circle at 14% 0%, rgba(59,130,246,0.34), transparent 62%), radial-gradient(circle at 90% 10%, rgba(16,185,129,0.26), transparent 60%)',
      };
    case 'obsidian-emerald':
      return {
        backgroundImage:
          'radial-gradient(circle at 86% 0%, rgba(16,185,129,0.24), transparent 62%)',
      };
    case 'action-daylight':
      return {
        backgroundImage:
          'radial-gradient(circle at 10% 0%, rgba(37,99,235,0.16), transparent 62%), radial-gradient(circle at 92% 8%, rgba(16,185,129,0.14), transparent 60%)',
      };
    case 'spatial-glass':
      return {
        backgroundImage:
          'radial-gradient(rgba(148,163,184,0.26) 0.75px, transparent 0.75px), radial-gradient(circle at 84% 12%, rgba(56,189,248,0.24), transparent 62%)',
        backgroundSize: '10px 10px, auto',
      };
    case 'swiss-editorial':
      return {
        backgroundImage:
          'linear-gradient(to right, rgba(9,9,11,0.04) 1px, transparent 1px)',
        backgroundSize: '18px 18px',
      };
    case 'spotlight-console':
      return {
        backgroundImage:
          'radial-gradient(circle at 50% 0%, rgba(99,102,241,0.32), transparent 64%), radial-gradient(circle at 85% 95%, rgba(16,185,129,0.18), transparent 60%)',
      };
    default:
      return {};
  }
}
