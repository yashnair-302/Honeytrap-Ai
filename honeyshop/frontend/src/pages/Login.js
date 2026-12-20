import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth.js';

export default function Login() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState('');

  async function handleSubmit(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await login(form.get('email'), form.get('password'));
      navigate('/dashboard');
    } catch (failure) {
      setError(failure.message);
    }
  }

  return (
    <section className="form-page">
      <h1>Sign in</h1>
      <p className="muted">See your orders, delivery status and account details.</p>
      <form className="form" onSubmit={handleSubmit}>
        <label>Email<input name="email" type="email" autoComplete="username" required /></label>
        <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <button type="submit" className="button large">Sign in</button>
      </form>
      <p className="muted">New to HoneyShop? <Link to="/register">Create an account</Link></p>
    </section>
  );
}
