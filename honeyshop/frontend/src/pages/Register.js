import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth.js';

export default function Register() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState('');

  async function handleSubmit(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    try {
      await register(form.get('name'), form.get('email'), form.get('password'));
      navigate('/dashboard');
    } catch (failure) {
      setError(failure.message);
    }
  }

  return (
    <section className="form-page">
      <h1>Create an account</h1>
      <p className="muted">This is a demonstration shop. Use made-up details.</p>
      <form className="form" onSubmit={handleSubmit}>
        <label>Name<input name="name" type="text" autoComplete="name" required /></label>
        <label>Email<input name="email" type="email" autoComplete="username" required /></label>
        <label>Password<input name="password" type="password" autoComplete="new-password" required /></label>
        {error && <p className="form-error" role="alert">{error}</p>}
        <button type="submit" className="button large">Create account</button>
      </form>
      <p className="muted">Already registered? <Link to="/login">Sign in</Link></p>
    </section>
  );
}
