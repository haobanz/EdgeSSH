import { resolve } from 'node:path';
import { ironRdp, rdpPackage } from './rdp-vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [ironRdp()],
  optimizeDeps: { exclude: [rdpPackage] },
  root: 'frontend',
  base: '/',
  server: {
    port: 5173,
    proxy: {
      '/_forward': {
        target: 'http://127.0.0.1:8787',
      },
      '/auth': {
        target: 'http://127.0.0.1:8787',
      },
      '/api': {
        target: 'http://127.0.0.1:8787',
        ws: true,
      },
    },
  },
  esbuild: {
    // xterm 6 is already optimized; syntax minification can break DECRQM handling.
    minifySyntax: false,
  },
  build: {
    rollupOptions: { input: [resolve('frontend/index.html'), resolve('frontend/rdp.html')] },
    outDir: '../dist',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },
  },
});
