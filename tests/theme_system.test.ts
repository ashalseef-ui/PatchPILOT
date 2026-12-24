import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ACCENT_PRESETS,
  DEFAULT_THEME_STATE,
  getAccessibleAccentFg,
  LEGACY_THEME_STORAGE_KEYS,
  LAYOUT_OPTIONS,
  loadThemeState,
  resolveAccentHex,
  saveThemeState,
  THEME_PRESETS,
  THEME_STORAGE_KEYS,
  type StorageLike,
} from '../src/theme/themeConfig.ts';

function createMemoryStorage(initial: Record<string, string> = {}): StorageLike & { data: Record<string, string> } {
  const data: Record<string, string> = { ...initial };
  return {
    data,
    getItem: (key) => (Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null),
    setItem: (key, value) => {
      data[key] = value;
    },
  };
}

describe('Theme System Configuration & Persistence', () => {
  it('defines all 5 built-in presets, 6 concept themes, 4 layout shells, and 8 accent options', () => {
    assert.deepEqual(
      THEME_PRESETS.map((p) => p.id),
      [
        'studio-obsidian',
        'tactical-amber',
        'nordic-daylight',
        'spatial-atlas',
        'prism-pulse',
        'bento-aurora',
        'obsidian-emerald',
        'action-daylight',
        'spatial-glass',
        'swiss-editorial',
        'spotlight-console',
      ]
    );
    assert.deepEqual(
      LAYOUT_OPTIONS.map((l) => l.id),
      ['sidebar', 'rail-dock', 'top-ribbon', 'floating-dock']
    );
    assert.equal(ACCENT_PRESETS.length, 8);
    assert.equal(ACCENT_PRESETS[0].id, 'theme-default');
  });

  it('persists preferences under seefscan-* localStorage keys', () => {
    const storage = createMemoryStorage();
    saveThemeState(
      {
        presetId: 'spatial-atlas',
        layout: 'floating-dock',
        accent: '#f43f5e',
        density: 'compact',
        radius: 'soft',
      },
      storage
    );

    assert.equal(storage.data[THEME_STORAGE_KEYS.preset], 'spatial-atlas');
    assert.equal(storage.data[THEME_STORAGE_KEYS.colorMode], 'dark');
    assert.equal(storage.data[THEME_STORAGE_KEYS.layout], 'floating-dock');
    assert.equal(storage.data[THEME_STORAGE_KEYS.accent], '#f43f5e');
    assert.equal(storage.data[THEME_STORAGE_KEYS.density], 'compact');
    assert.equal(storage.data[THEME_STORAGE_KEYS.radius], 'soft');

    const loaded = loadThemeState(storage);
    assert.deepEqual(loaded, {
      presetId: 'spatial-atlas',
      layout: 'floating-dock',
      accent: '#f43f5e',
      density: 'compact',
      radius: 'soft',
    });
  });

  it('migrates legacy netwatch-* keys into seefscan-* keys seamlessly', () => {
    const storage = createMemoryStorage({
      [LEGACY_THEME_STORAGE_KEYS.preset]: 'tactical-amber',
      [LEGACY_THEME_STORAGE_KEYS.layout]: 'rail-dock',
      [LEGACY_THEME_STORAGE_KEYS.accent]: '#f59e0b',
      [LEGACY_THEME_STORAGE_KEYS.density]: 'spacious',
      [LEGACY_THEME_STORAGE_KEYS.radius]: 'sharp',
    });

    const loaded = loadThemeState(storage);
    assert.deepEqual(loaded, {
      presetId: 'tactical-amber',
      layout: 'rail-dock',
      accent: '#f59e0b',
      density: 'spacious',
      radius: 'sharp',
    });
    assert.equal(storage.data[THEME_STORAGE_KEYS.preset], 'tactical-amber');
    assert.equal(storage.data[THEME_STORAGE_KEYS.layout], 'rail-dock');
  });

  it('falls back safely to defaults on unknown or malformed stored values', () => {
    const storage = createMemoryStorage({
      [THEME_STORAGE_KEYS.preset]: 'unknown-preset',
      [THEME_STORAGE_KEYS.layout]: 'invalid-layout',
      [THEME_STORAGE_KEYS.accent]: 'not-a-color',
      [THEME_STORAGE_KEYS.density]: 'huge',
      [THEME_STORAGE_KEYS.radius]: 'bubble',
    });
    assert.deepEqual(loadThemeState(storage), DEFAULT_THEME_STATE);
  });

  it('resolves theme-native accents and picks accessible foreground ink', () => {
    assert.equal(resolveAccentHex({ presetId: 'spatial-atlas', accent: 'theme-default' }), '#14f1d9');
    assert.equal(resolveAccentHex({ presetId: 'prism-pulse', accent: '#ef4444' }), '#ef4444');
    assert.equal(resolveAccentHex({ presetId: 'bento-aurora', accent: 'theme-default' }), '#3b82f6');
    assert.equal(resolveAccentHex({ presetId: 'obsidian-emerald', accent: 'theme-default' }), '#10b981');
    assert.equal(resolveAccentHex({ presetId: 'action-daylight', accent: 'theme-default' }), '#2563eb');
    assert.equal(resolveAccentHex({ presetId: 'spatial-glass', accent: 'theme-default' }), '#38bdf8');
    assert.equal(resolveAccentHex({ presetId: 'swiss-editorial', accent: 'theme-default' }), '#2563eb');
    assert.equal(resolveAccentHex({ presetId: 'spotlight-console', accent: 'theme-default' }), '#6366f1');
    // Bright accents require dark foreground ink for WCAG contrast
    assert.equal(getAccessibleAccentFg('#14f1d9'), '#061114');
    assert.equal(getAccessibleAccentFg('#f59e0b'), '#061114');
    assert.equal(getAccessibleAccentFg('#10b981'), '#061114');
    assert.equal(getAccessibleAccentFg('#38bdf8'), '#061114');
    // Deep accents use white foreground ink
    assert.equal(getAccessibleAccentFg('#2563eb'), '#ffffff');
    assert.equal(getAccessibleAccentFg('#7c3aed'), '#ffffff');
  });
});
