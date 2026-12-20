import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

export default defineConfig({
  base: '/',
  plugins: [svelte()],
  server: {
    proxy: {
      '/search': 'http://127.0.0.1:8080',
      '/stats': 'http://127.0.0.1:8080',
      '/resolver-coverage': 'http://127.0.0.1:8080',
      '/resolver-providers': 'http://127.0.0.1:8080',
      '/country-dependencies': 'http://127.0.0.1:8080',
      '/host': 'http://127.0.0.1:8080',
      '/domains': 'http://127.0.0.1:8080',
      '/health': 'http://127.0.0.1:8080',
      '/admin': 'http://127.0.0.1:8080',
    },
  },
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
  },
});
