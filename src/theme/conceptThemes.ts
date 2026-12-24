import type { ThemePreset } from './themeConfig.ts';

export type ConceptThemePresetId =
  | 'bento-aurora'
  | 'obsidian-emerald'
  | 'action-daylight'
  | 'spatial-glass'
  | 'swiss-editorial'
  | 'spotlight-console';

export type ConceptThemePreset = Omit<ThemePreset, 'id'> & {
  id: ConceptThemePresetId;
};

/**
 * Six curated PatchPilot visual themes added as a standalone module.
 * Each entry defines pure appearance defaults (no sample data or behavior changes).
 */
export const CONCEPT_THEME_PRESETS: ConceptThemePreset[] = [
  {
    id: 'bento-aurora',
    name: 'Bento Aurora',
    colorMode: 'dark',
    tagline: 'Deep obsidian-navy canvas with subtle cobalt and emerald glow washes.',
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
    tagline: 'Airy alabaster canvas with soft cobalt-mint wash and rounded white cards.',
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
    tagline: 'Midnight dot-grid atmosphere with frosted glass panels and sky highlights.',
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
    tagline: 'Gallery-crisp white canvas with razor hairlines, sharp edges, and bold cobalt.',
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
