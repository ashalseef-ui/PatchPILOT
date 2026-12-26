# SeefScan Theming & UI Layout System

SeefScan features a modular, highly customizable theming and layout engine designed for network engineers and IT administrators. It supports multiple aesthetic presets, responsive layout shells, adjustable information density, border radiuses, and dynamic accent color overrides.

---

## 1. Built-in Theme Presets

SeefScan includes 9 curated theme presets tailored for different operational environments and lighting conditions:

| Theme ID | Name | Color Mode | Tagline & Description | Default Layout | Accent Color |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`tactical-amber`** | **Tactical NOC** | Dark | Matte carbon canvas with fine architectural grid hairlines, warm amber & ice-cyan highlights, and sharp 2px geometry. | Slim Icon Rail | Amber (`#f59e0b`) |
| **`nordic-daylight`** | **Nordic Daylight** | Light | Alabaster studio paper with white hairline cards and cobalt-blue precision. | Top Ribbon | Cobalt (`#2563eb`) |
| **`prism-pulse`** | **Prism Pulse** | Light | Energized luminous canvas with crisp daylight white cards, vivid violet-cyan-coral accents, and breathing radial gauges. | Top Ribbon | Electric Violet (`#7c3aed`) |
| **`aurora-glass`** | **Aurora Glass** | Light | Luminous frosted-glass cards over a mint, sky, and lavender wash with floating dock. | Floating Dock | Aurora Azure (`#0369a1`) |
| **`high-contrast`** | **High-Contrast Studio** | Light | Zero-blur bright-room accessibility design with bold 2px frames and solid active tabs. | Full Sidebar | Bold Cobalt (`#1d4ed8`) |
| **`twilight-slate`** | **Twilight Slate** | Dark | Soft mid-slate surfaces with inset rim highlights to cut glare during long NOC shifts. | Slim Icon Rail | Soft Sky (`#38bdf8`) |
| **`obsidian-emerald`** | **Obsidian Emerald** | Dark | Graphite-carbon workbench with slim icon rail and crisp emerald highlights. | Slim Icon Rail | Emerald (`#10b981`) |
| **`spatial-glass`** | **Spatial Glass** | Dark | Midnight dot-grid atmosphere with frosted glass panels and segmented glass tabs. | Top Ribbon | Sky Glass (`#38bdf8`) |
| **`swiss-editorial`** | **Swiss Editorial** | Light | Gallery-crisp white canvas with zero drop shadows, razor hairlines, and sharp edges. | Top Ribbon | Swiss Cobalt (`#2563eb`) |

---

## 2. Layout Shell Modes

Users can switch between 4 distinct navigation shells depending on screen real estate and workflow preferences:

1. **Full Sidebar (`sidebar`)**: A traditional 224px vertical navigation rail featuring live category counts and structured collapsible sections.
2. **Slim Icon Rail (`rail-dock`)**: A compact 64px icon-only vertical rail designed to maximize horizontal table width for dense asset inventories.
3. **Top Ribbon (`top-ribbon`)**: A single-row horizontal navigation bar situated at the top, eliminating side rails entirely for a clean editorial layout.
4. **Floating Dock (`floating-dock`)**: A modern centered frosted glass app dock floating at the bottom or top of the viewport.

---

## 3. Customization & Styling Tokens

The theme engine dynamically configures CSS custom properties and DOM attributes on the root `<html>` element:

* **Data Attributes**:
  * `data-ui-theme`: Active theme ID (`nordic-daylight`, `tactical-amber`, etc.)
  * `data-layout`: Active shell mode (`sidebar`, `rail-dock`, `top-ribbon`, `floating-dock`)
  * `data-density`: Information spacing (`compact`, `balanced`, `spacious`)
  * `data-radius`: Corner geometry (`sharp` = 0px/2px, `crisp` = 6px/8px, `soft` = 12px/16px)
* **CSS Variables**:
  * `--nw-accent`: Dynamic accent color hex override (e.g., `#10b981`, `#f59e0b`, `#2563eb`, `#14f1d9`, `#7c3aed`, etc.)

---

## 4. Accent Color Presets

In addition to theme-native accent colors, operators can instantly override the system accent with 8 curated presets:
* **Theme Native** (`theme-default`)
* **Emerald** (`#10b981`)
* **Amber** (`#f59e0b`)
* **Cobalt** (`#2563eb`)
* **Bioluminescent Teal** (`#14f1d9`)
* **Electric Violet** (`#7c3aed`)
* **Prism Coral** (`#f43f5e`)
* **Signal Red** (`#ef4444`)

---

## 5. State Persistence

All theme preferences are automatically synchronized with browser `localStorage` under keys prefixed with `seefscan-` (with seamless migration fallbacks for legacy `netwatch-` keys):
* `seefscan-theme-preset`
* `seefscan-theme` (`dark` / `light`)
* `seefscan-layout-mode`
* `seefscan-accent`
* `seefscan-density`
* `seefscan-radius`
