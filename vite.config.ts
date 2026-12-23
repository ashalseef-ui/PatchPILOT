import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig(() => {
  const rootDir = path.resolve(import.meta.dirname);
  const ignoredDirs = [
    path.resolve(rootDir, 'patch-repository'),
    path.resolve(rootDir, 'data'),
    path.resolve(rootDir, 'dist'),
    path.resolve(rootDir, 'dist-server'),
  ];
  if (process.env.PATCHPILOT_DATA_DIR?.trim()) {
    ignoredDirs.push(path.resolve(rootDir, process.env.PATCHPILOT_DATA_DIR.trim()));
  }
  if (process.env.PATCHPILOT_SQLITE_FILE?.trim()) {
    ignoredDirs.push(path.resolve(rootDir, path.dirname(process.env.PATCHPILOT_SQLITE_FILE.trim())));
  }
  const ignoredFileExtRe = /\.(?:cab|msu|msi|exe|msp|partial|tmp|sqlite|sqlite-wal|sqlite-shm|sqlite-journal)$/i;
  const shouldIgnoreWatchPath = (filePath: string): boolean => {
    const resolved = path.resolve(rootDir, filePath);
    const cmpTarget = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    for (const dir of ignoredDirs) {
      const cmpDir = process.platform === 'win32' ? dir.toLowerCase() : dir;
      if (cmpTarget === cmpDir || cmpTarget.startsWith(cmpDir + path.sep)) {
        return true;
      }
    }
    return ignoredFileExtRe.test(resolved);
  };

  return {
    plugins: [
      react(),
      tailwindcss(),
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(import.meta.dirname, 'dist');
          const srcAssets = path.resolve(import.meta.dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
    ],
    // Pre-bundle pre-installed React hook libraries at boot so lazy discovery
    // with HMR disabled cannot split React across mismatched .vite/deps hashes.
    optimizeDeps: {
      include: ['react', 'react-dom', 'react-dom/client', 'lucide-react'],
    },
    resolve: {
      dedupe: ['react', 'react-dom'],
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    build: {
      rolldownOptions: {
        output: {
          codeSplitting: {
            groups: [
              {
                name: 'vendor-react',
                test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/,
                priority: 20,
              },
            ],
          },
        },
      },
    },
    server: {
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch:
        process.env.DISABLE_HMR === 'true'
          ? null
          : {
              ignored: shouldIgnoreWatchPath,
            },
    },
  };
});
