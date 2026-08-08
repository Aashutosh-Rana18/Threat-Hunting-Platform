import { useState, type FormEvent } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { ShieldAlert, KeyRound, UserPlus, Building2 } from 'lucide-react';
import { api, setToken } from '../lib/api';

export function Signup() {
  const navigate = useNavigate();
  const [step, setStep] = useState<'form' | 'verify'>('form');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [code, setCode] = useState('');
  const [signupToken, setSignupToken] = useState('');
  const [emailStatus, setEmailStatus] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSignup(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.signup(username, email, password, organizationName);
      setSignupToken(res.signup_token);
      setEmailStatus(res.email_status);
      setStep('verify');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Signup failed');
    } finally {
      setLoading(false);
    }
  }

  async function handleVerify(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.signupVerify(signupToken, code);
      setToken(res.access_token || null);
      localStorage.setItem('thap_user', JSON.stringify({ username: res.username, role: res.role }));
      navigate('/');
      window.location.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid code');
    } finally {
      setLoading(false);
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
            <h1 className="font-mono text-lg font-semibold text-ink">Create Account</h1>
            <p className="text-xs text-muted">SentinelHunt AI — THAP</p>
          </div>
        </div>

        {step === 'form' ? (
          <form onSubmit={handleSignup} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div>
              <label className="mb-1.5 flex items-center gap-1.5 text-xs font-mono tracking-wide text-muted">
                <Building2 size={12} /> COMPANY / ORGANIZATION NAME
              </label>
              <input
                value={organizationName}
                onChange={(e) => setOrganizationName(e.target.value)}
                placeholder="e.g. Acme Corp"
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                required
                autoFocus
              />
              <p className="mt-1 text-[11px] text-dim">
                New name → you become that organization's admin. Existing name → you join it as a viewer, pending promotion.
              </p>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">USERNAME</label>
              <input value={username} onChange={(e) => setUsername(e.target.value)} className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal" required />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">EMAIL</label>
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal" required />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">PASSWORD</label>
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal" required minLength={8} />
            </div>

            {error && <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">{error}</div>}

            <button type="submit" disabled={loading} className="flex w-full items-center justify-center gap-2 rounded bg-signal py-2 text-sm font-medium text-void hover:opacity-90 disabled:opacity-50">
              <UserPlus size={15} /> {loading ? 'Creating…' : 'Create account'}
            </button>
            <p className="text-center text-xs text-muted">Already have an account? <Link to="/login" className="text-signal hover:underline">Sign in</Link></p>
          </form>
        ) : (
          <form onSubmit={handleVerify} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div className="flex flex-col items-center gap-2 pb-2 text-center">
              <KeyRound size={20} className="text-signal" />
              <p className="text-sm text-ink">Enter the 6-digit code sent to {email}</p>
              {emailStatus === 'DEV_LOGGED' && (
                <p className="rounded bg-panel-raised px-2 py-1 text-[11px] text-threat-moderate">
                  Dev mode: no SMTP configured — check <code className="font-mono">docker compose logs backend</code> for the code.
                </p>
              )}
            </div>
            <input
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-center font-mono text-lg tracking-[0.5em] text-ink outline-none focus:border-signal"
              inputMode="numeric"
              maxLength={6}
              autoFocus
              required
            />
            {error && <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">{error}</div>}
            <button type="submit" disabled={loading || code.length !== 6} className="w-full rounded bg-signal py-2 text-sm font-medium text-void hover:opacity-90 disabled:opacity-50">
              {loading ? 'Verifying…' : 'Verify & create account'}
            </button>
            <button type="button" onClick={() => setStep('form')} className="w-full text-center text-xs text-muted hover:text-ink">← back</button>
          </form>
        )}
      </div>
    </div>
  );
}