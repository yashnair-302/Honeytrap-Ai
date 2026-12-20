import Dashboard from './dashboard.js';

// Every address is this one page: the records it shows exist only on the
// running platform, so nothing about them can be rendered at build time.
export const generateStaticParams = () => [{ path: [] }];
export const dynamicParams = false;

export default function Page() {
  return <Dashboard />;
}
