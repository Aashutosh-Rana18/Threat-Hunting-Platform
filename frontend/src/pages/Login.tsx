import { useState, type FormEvent } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { ShieldAlert, KeyRound } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function Login() {
  const { login, verifyPendingCode, cancelPending, pending, loading, error } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');

  async function handlePasswordSubmit(e: FormEvent) {
    e.preventDefault();
    try {
      await login(username, password);
      if (pending === 'none') {
        navigate('/');
      }
    } catch {
      /* error surfaced via context */
    }
  }

  async function handleCodeSubmit(e: FormEvent) {
    e.preventDefault();
    try {
      await verifyPendingCode(code);
      navigate('/');
    } catch {
      /* error surfaced via context */
    }
  }

  return (
    <div className="flex h-screen items-center justify-center bg-void">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-signal/15 ring-1 ring-signal/30">
            <ShieldAlert size={22} className="text-signal" />
          </div>
          <div className="text-center">
            <h1 className="font-mono text-lg font-semibold text-ink">SentinelHunt AI</h1>
            <p className="text-xs text-muted">Advanced Threat Hunting Analytics Platform</p>
          </div>
        </div>

        {pending === 'none' ? (
          <form onSubmit={handlePasswordSubmit} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">USERNAME</label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                autoFocus
                required
              />
            </div>
            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="block text-xs font-mono tracking-wide text-muted">PASSWORD</label>
                <Link to="/forgot-password" className="text-xs text-signal hover:underline">Forgot password?</Link>
              </div>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                required
              />
            </div>

            {error && (
              <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded bg-signal py-2 text-sm font-medium text-void transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {loading ? 'Signing in…' : 'Sign in'}
            </button>

            <p className="text-center text-xs text-muted">
              No account? <Link to="/signup" className="text-signal hover:underline">Sign up</Link>
            </p>
          </form>
        ) : (
          <form onSubmit={handleCodeSubmit} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div className="flex flex-col items-center gap-2 pb-2 text-center">
              <KeyRound size={20} className="text-signal" />
              <p className="text-sm text-ink">
                {pending === 'mfa'
                  ? 'Enter the 6-digit code from your authenticator app'
                  : 'Enter the 6-digit code sent to your email'}
              </p>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">CODE</label>
              <input
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-center font-mono text-lg tracking-[0.5em] text-ink outline-none focus:border-signal"
                inputMode="numeric"
                maxLength={6}
                autoFocus
                required
              />
            </div>

            {error && (
              <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={loading || code.length !== 6}
              className="w-full rounded bg-signal py-2 text-sm font-medium text-void transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {loading ? 'Verifying…' : 'Verify'}
            </button>
            <button type="button" onClick={cancelPending} className="w-full text-center text-xs text-muted hover:text-ink">
              ← back to password
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
