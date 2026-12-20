import react from '@vitejs/plugin-react';
import { transformWithOxc } from 'vite';

/** Lets React markup live in ordinary .js files. Used by both websites. */
export const reactInJs = () => [
  {
    name: 'react-markup-in-js',
    enforce: 'pre',
    config: () => ({ optimizeDeps: { rolldownOptions: { moduleTypes: { '.js': 'jsx' } } } }),
    transform(code, id) {
      const path = id.split('?')[0];
      if (!path.endsWith('.js') || path.includes('node_modules') || path.startsWith('\0')) return null;
      return transformWithOxc(code, path, { lang: 'jsx', jsx: { runtime: 'automatic' } });
    },
  },
  react(),
];
