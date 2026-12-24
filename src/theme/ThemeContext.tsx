import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  applyThemeToDocument,
  DEFAULT_THEME_STATE,
  getThemePreset,
  loadThemeState,
  resolveAccentHex,
  saveThemeState,
  type DensityMode,
  type LayoutMode,
  type RadiusMode,
  type ThemePreset,
  type ThemePresetId,
  type ThemeState,
} from './themeConfig.ts';

interface ThemeContextValue {
  theme: ThemeState;
  preset: ThemePreset;
  isDark: boolean;
  resolvedAccent: string;
  setPreset: (presetId: ThemePresetId, options?: { applyDefaults?: boolean }) => void;
  setLayout: (layout: LayoutMode) => void;
  setAccent: (accent: string) => void;
  setDensity: (density: DensityMode) => void;
  setRadius: (radius: RadiusMode) => void;
  resetTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function getBrowserStorage(): Storage | null {
  try {
    return typeof window !== 'undefined' ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<ThemeState>(() => loadThemeState(getBrowserStorage()));

  useEffect(() => {
    applyThemeToDocument(theme);
    saveThemeState(theme, getBrowserStorage());
  }, [theme]);

  const setPreset = useCallback(
    (presetId: ThemePresetId, options?: { applyDefaults?: boolean }) => {
      const target = getThemePreset(presetId);
      const applyDefaults = options?.applyDefaults ?? true;
      setTheme((prev) => ({
        ...prev,
        presetId,
        layout: applyDefaults ? target.defaultLayout : prev.layout,
        radius: applyDefaults ? target.defaultRadius : prev.radius,
        accent: applyDefaults ? 'theme-default' : prev.accent,
      }));
    },
    []
  );

  const setLayout = useCallback((layout: LayoutMode) => {
    setTheme((prev) => (prev.layout === layout ? prev : { ...prev, layout }));
  }, []);

  const setAccent = useCallback((accent: string) => {
    setTheme((prev) => (prev.accent === accent ? prev : { ...prev, accent }));
  }, []);

  const setDensity = useCallback((density: DensityMode) => {
    setTheme((prev) => (prev.density === density ? prev : { ...prev, density }));
  }, []);

  const setRadius = useCallback((radius: RadiusMode) => {
    setTheme((prev) => (prev.radius === radius ? prev : { ...prev, radius }));
  }, []);

  const resetTheme = useCallback(() => {
    setTheme({ ...DEFAULT_THEME_STATE });
  }, []);

  const value = useMemo<ThemeContextValue>(() => {
    const preset = getThemePreset(theme.presetId);
    return {
      theme,
      preset,
      isDark: preset.colorMode === 'dark',
      resolvedAccent: resolveAccentHex(theme),
      setPreset,
      setLayout,
      setAccent,
      setDensity,
      setRadius,
      resetTheme,
    };
  }, [theme, setPreset, setLayout, setAccent, setDensity, setRadius, resetTheme]);

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used within a ThemeProvider');
  }
  return ctx;
}
