import { defineConfig } from 'vite';
import { reactInJs } from '../../frontend/jsx.js';

export default defineConfig({
  plugins: [reactInJs()],
  server: { port: 4110, proxy: { '/api': 'http://127.0.0.1:4100' } },
});
