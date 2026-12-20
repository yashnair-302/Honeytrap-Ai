'use client';

import dynamic from 'next/dynamic';

// Signed-in data and the code editor need a browser, so this part is never rendered on a server.
const Dashboard = dynamic(
  async () => {
    const [{ BrowserRouter }, { default: App }] = await Promise.all([import('react-router-dom'), import('../../App.js')]);
    return function Client() {
      return (
        <BrowserRouter>
          <App />
        </BrowserRouter>
      );
    };
  },
  { ssr: false },
);

export default Dashboard;
