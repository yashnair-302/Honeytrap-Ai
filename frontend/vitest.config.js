import { defineConfig } from 'vitest/config';
import { reactInJs } from './jsx.js';

export default defineConfig({
  plugins: [reactInJs()],
  test: {
    environment: 'jsdom',
    include: ['tests/**/*.test.js'],
    globalSetup: './tests/server.js',
    setupFiles: './tests/browser.js',
    testTimeout: 150_000,
    hookTimeout: 90_000,
  },
});
