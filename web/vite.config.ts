import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const apiTarget = process.env.VITE_API_TARGET;

export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2020',
    cssCodeSplit: false,
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: apiTarget ? { '/api': { target: apiTarget, changeOrigin: false } } : undefined,
  },
});
