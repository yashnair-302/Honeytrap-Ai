import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { Route, Routes } from 'react-router-dom';
import { Empty, LinkButton, Loading, Problem } from './components/ui.js';
import Shell from './layouts/Shell.js';
import { get } from './lib/api.js';
import { connect } from './lib/live.js';
import Login from './views/Login.js';
import Overview from './views/Overview.js';

const page = (load) => {
  const Page = lazy(load);
  return (
    <Suspense fallback={<Loading lines={5} />}>
      <Page />
    </Suspense>
  );
};

const NotFound = () => <Empty action={<LinkButton to="/">Go to the overview</LinkButton>}>There is no page at this address.</Empty>;

export default function App() {
  const [session, setSession] = useState(null);
  const [error, setError] = useState(null);
  const check = useCallback(
    () =>
      get('/auth/status').then(
        (s) => {
          setError(null);
          setSession(s);
        },
        (e) => setError(e.message),
      ),
    [],
  );
  useEffect(() => {
    check();
    window.addEventListener('signed-out', check);
    return () => window.removeEventListener('signed-out', check);
  }, [check]);
  const signedIn = Boolean(session?.user);
  useEffect(() => (signedIn ? connect() : undefined), [signedIn]);

  if (error)
    return (
      <div className="p-8">
        <Problem>The server could not be reached. Start it with npm start, then reload this page.</Problem>
      </div>
    );
  if (!session) return <Loading />;
  if (!signedIn) return <Login local={session.localSignIn} onDone={check} />;
  return (
    <Routes>
      {/* In the open demo everyone is a guest; the administrator signs in here, from Settings. */}
      <Route path="admin-sign-in" element={<Login local={false} admin onDone={() => window.location.assign('/settings')} />} />
      <Route element={<Shell user={session.user} />}>
        <Route index element={<Overview />} />
        <Route path="applications" element={page(() => import('./views/Applications.js'))} />
        <Route path="applications/:id" element={page(() => import('./views/Application.js'))} />
        <Route path="twins" element={page(() => import('./views/Twins.js'))} />
        <Route path="twins/:id" element={page(() => import('./views/Twins.js'))} />
        <Route path="monitoring" element={page(() => import('./views/Monitoring.js'))} />
        <Route path="investigations/:id" element={page(() => import('./views/Investigation.js'))} />
        <Route path="agents" element={page(() => import('./views/Agents.js'))} />
        <Route path="intelligence" element={page(() => import('./views/Intelligence.js'))} />
        <Route path="vulnerabilities" element={page(() => import('./views/Vulnerabilities.js'))} />
        <Route path="audit" element={page(() => import('./views/Audit.js'))} />
        <Route path="remediation" element={page(() => import('./views/Remediation.js'))} />
        <Route path="verification" element={page(() => import('./views/Verification.js'))} />
        <Route path="evolution" element={page(() => import('./views/Evolution.js'))} />
        <Route path="settings" element={page(() => import('./views/Settings.js'))} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
