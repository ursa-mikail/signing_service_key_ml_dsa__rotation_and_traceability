import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
// Dev only (`npm run dev`): proxy /api to a locally running signerd.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': { target: 'http://localhost:8481', rewrite: p => p.replace(/^\/api/, '') } } },
});
