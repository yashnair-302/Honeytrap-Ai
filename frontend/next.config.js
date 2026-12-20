import { PHASE_DEVELOPMENT_SERVER } from 'next/constants.js';

/** The code viewer ships an older copy of DOMPurify with known flaws. Use the maintained package instead. */
const currentSanitizer = (config, { webpack }) => {
  config.plugins.push(
    new webpack.NormalModuleReplacementPlugin(/[\\/]dompurify\.js$/, (resource) => {
      if (/monaco-editor/.test(resource.context)) resource.request = 'dompurify';
    }),
  );
  return config;
};

export default (phase) => ({
  reactStrictMode: true,
  images: { unoptimized: true },
  webpack: currentSanitizer,
  ...(phase === PHASE_DEVELOPMENT_SERVER
    ? // `npm run dev:dashboard` forwards API calls to the running platform.
      { rewrites: async () => [{ source: '/api/:path*', destination: 'http://127.0.0.1:5000/api/:path*' }] }
    : // Plain files, served by the platform itself.
      { output: 'export', distDir: 'dist' }),
});
