import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth.js';

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  async function signOut() {
    await logout();
    navigate('/');
  }

  return (
    <div className="page">
      <header className="topbar">
        <Link to="/" className="brand">
          <svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true">
            <path d="M12 1l9.5 5.5v11L12 23l-9.5-5.5v-11z" fill="currentColor" />
          </svg>
          HoneyShop
        </Link>
        <nav className="nav" aria-label="Main">
          <NavLink to="/products">Products</NavLink>
          {user && <NavLink to="/dashboard">Dashboard</NavLink>}
          {user && <NavLink to="/orders">My orders</NavLink>}
          {user && <NavLink to="/profile">Profile</NavLink>}
        </nav>
        <div className="session">
          {user ? (
            <>
              <span className="who">{user.name}</span>
              <button type="button" className="button quiet" onClick={signOut}>Sign out</button>
            </>
          ) : (
            <Link to="/login" className="button">Sign in</Link>
          )}
        </div>
      </header>
      <main>
        <Outlet />
      </main>
      <footer className="footer">
        <p>HoneyShop sells honey from small Indian apiaries.</p>
        <p>Demonstration store. All people, orders and products are synthetic.</p>
      </footer>
    </div>
  );
}
