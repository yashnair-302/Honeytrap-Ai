import {
  BookOpenCheck,
  Bot,
  Bug,
  Copy,
  FileSearch,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  PackageOpen,
  Radar,
  Settings as Cog,
  Sprout,
  Wrench,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { Problem } from '../components/ui.js';
import { post } from '../lib/api.js';
import { useLive, useOnline } from '../lib/live.js';

const GROUPS = [
  ['', [{ to: '/', label: 'Overview', icon: LayoutDashboard }]],
  [
    'Protect',
    [
      { to: '/applications', label: 'Applications', icon: PackageOpen },
      { to: '/twins', label: 'Digital twins', icon: Copy },
      { to: '/monitoring', label: 'Honeypot monitoring', icon: Radar },
    ],
  ],
  [
    'Investigate',
    [
      { to: '/agents', label: 'AI agents', icon: Bot },
      { to: '/intelligence', label: 'Threat intelligence', icon: BookOpenCheck },
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: Bug },
      { to: '/audit', label: 'Code audit', icon: FileSearch },
    ],
  ],
  [
    'Fix and learn',
    [
      { to: '/remediation', label: 'Remediation', icon: Wrench },
      { to: '/verification', label: 'Verification', icon: FlaskConical },
      { to: '/evolution', label: 'Evolution', icon: Sprout },
    ],
  ],
  ['', [{ to: '/settings', label: 'Settings', icon: Cog }]],
];

export function Brand() {
  return (
    <span className="flex items-center gap-3">
      <span className="hex grid h-8 w-7 place-items-center bg-honey" aria-hidden>
        <span className="hex h-3.5 w-3 bg-ground" />
      </span>
      <span className="text-[0.9375rem] font-bold tracking-wide [font-stretch:115%]">HONEYTRAP AI</span>
    </span>
  );
}

export default function Shell({ user }) {
  const online = useOnline();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const { data: overview } = useLive('/dashboard/overview');
  useEffect(() => {
    setOpen(false);
    document.querySelector('main')?.scrollTo(0, 0);
  }, [pathname]);
  const signOut = () => post('/auth/logout').finally(() => window.dispatchEvent(new Event('signed-out')));

  return (
    <div className="flex h-dvh overflow-hidden">
      <a href="#content" className="sr-only focus:not-sr-only focus:fixed focus:z-30 focus:bg-honey focus:p-3 focus:text-ground">
        Skip to content
      </a>
      <aside className={`${open ? 'flex' : 'hidden'} fixed inset-0 z-20 w-full flex-col bg-ground lg:static lg:flex lg:w-60 lg:shrink-0 lg:border-r lg:border-line`}>
        <div className="flex h-16 shrink-0 items-center px-5">
          <Brand />
          <button type="button" className="ml-auto lg:hidden" onClick={() => setOpen(false)} aria-label="Close menu">
            <X />
          </button>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 pb-4" aria-label="Main">
          {GROUPS.map(([title, links], i) => (
            <div key={i} className="mt-3 first:mt-0">
              {title && <p className="px-3 pb-1 text-[0.8125rem] text-dim">{title}</p>}
              {links.map(({ to, label, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={to === '/'}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-md px-3 py-1.5 font-medium ${isActive ? 'bg-raised text-ink [&_svg]:text-honey' : 'text-dim hover:text-ink'}`
                  }
                >
                  <Icon size={17} aria-hidden />
                  {label}
                  {to === '/remediation' && overview?.waiting_for_approval > 0 && (
                    <span className="ml-auto rounded bg-honey px-1.5 text-xs font-bold text-ground" title="Waiting for approval">
                      {overview.waiting_for_approval}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="flex items-center justify-between gap-2 border-t border-line px-5 py-3 text-[0.8125rem]">
          <span className="min-w-0 truncate">
            {user.username === 'local-operator' ? 'This computer' : user.username.startsWith('guest') ? 'Guest' : user.username}
            <span className="block text-dim">{user.username.startsWith('guest') ? 'Open demo, no sign-in' : user.role === 'admin' ? 'Administrator' : 'View only'}</span>
          </span>
          {!user.username.startsWith('guest') && (
            <button type="button" onClick={signOut} className="text-dim hover:text-ink" aria-label="Sign out" title="Sign out">
              <LogOut size={17} />
            </button>
          )}
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line px-5 lg:hidden">
          <button type="button" onClick={() => setOpen(true)} aria-label="Open menu">
            <Menu />
          </button>
          <Brand />
        </header>
        <main id="content" className="flex-1 overflow-y-auto px-5 py-7 lg:px-8">
          <div className="mx-auto grid max-w-[84rem] grid-cols-[minmax(0,1fr)] gap-6">
            {!online && <Problem>The connection to the server was lost. This page reconnects by itself once the server is back.</Problem>}
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
