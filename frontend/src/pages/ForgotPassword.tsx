import { useState, type FormEvent } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { ShieldAlert, KeyRound, User } from 'lucide-react';
import { api } from '../lib/api';

export function ForgotPassword() {
  const navigate = useNavigate();
  const [step, setStep] = useState<'identify' | 'reset' | 'done'>('identify');
  const [identifier, setIdentifier] = useState('');
  const [code, setCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleRequestCode(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await api.forgotPassword(identifier);
      setResetToken(res.reset_token);
      setMessage(res.message);
      setStep('reset');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed');
    } finally {
      setLoading(false);
    }
  }

  async function handleReset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await api.resetPassword(resetToken, code, newPassword);
      setStep('done');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reset failed');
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
          <h1 className="font-mono text-lg font-semibold text-ink">Reset Password</h1>
        </div>

        {step === 'identify' && (
          <form onSubmit={handleRequestCode} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div className="flex flex-col items-center gap-2 pb-1 text-center">
              <User size={18} className="text-signal" />
              <p className="text-sm text-muted">Enter your username or email — we'll send a reset code to the account's email.</p>
            </div>
            <input
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              placeholder="username or email"
              className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
              required
              autoFocus
            />
            {error && <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">{error}</div>}
            <button type="submit" disabled={loading} className="w-full rounded bg-signal py-2 text-sm font-medium text-void hover:opacity-90 disabled:opacity-50">
              {loading ? 'Sending…' : 'Send reset code'}
            </button>
            <p className="text-center text-xs text-muted"><Link to="/login" className="text-signal hover:underline">← back to sign in</Link></p>
          </form>
        )}

        {step === 'reset' && (
          <form onSubmit={handleReset} className="space-y-4 rounded-lg border border-hairline bg-panel p-6">
            <div className="flex flex-col items-center gap-2 pb-1 text-center">
              <KeyRound size={18} className="text-signal" />
              <p className="text-sm text-ink">{message}</p>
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
            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">NEW PASSWORD</label>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                required
                minLength={8}
              />
            </div>
            {error && <div className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-2 text-xs text-threat-critical">{error}</div>}
            <button type="submit" disabled={loading || code.length !== 6} className="w-full rounded bg-signal py-2 text-sm font-medium text-void hover:opacity-90 disabled:opacity-50">
              {loading ? 'Resetting…' : 'Reset password'}
            </button>
          </form>
        )}

        {step === 'done' && (
          <div className="space-y-4 rounded-lg border border-hairline bg-panel p-6 text-center">
            <p className="text-sm text-ink">Password reset successfully.</p>
            <button onClick={() => navigate('/login')} className="w-full rounded bg-signal py-2 text-sm font-medium text-void hover:opacity-90">
              Go to sign in
            </button>
          </div>
        )}
      </div>
    </div>
  );
}