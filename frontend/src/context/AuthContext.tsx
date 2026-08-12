import { createContext, useContext, useState, useCallback, useEffect, type ReactNode } from 'react';
import { api, setToken } from '../lib/api';

interface AuthUser {
  username: string;
  role: string;
  is_approved: boolean;
}

type PendingKind = 'none' | 'mfa' | 'email_otp';

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  error: string | null;
  pending: PendingKind;
  login: (username: string, password: string) => Promise<void>;
  verifyPendingCode: (code: string) => Promise<void>;
  cancelPending: () => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(() => {
    const stored = localStorage.getItem('thap_user');
    return stored ? JSON.parse(stored) : null;
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [pendingKind, setPendingKind] = useState<PendingKind>('none');

  // On every app load where a token exists, re-verify identity + role against the
  // server rather than trusting the cached copy indefinitely -- if an admin changes
  // this user's role, the UI reflects it on next load instead of showing stale info.
  useEffect(() => {
    if (!localStorage.getItem('thap_token')) return;
    api.me()
      .then((me) => {
        const fresh = { username: me.username, role: me.role, is_approved: me.is_approved };
        localStorage.setItem('thap_user', JSON.stringify(fresh));
        setUser(fresh);
      })
      .catch(() => {
        // token invalid/expired -- the 401 interceptor in api.ts already clears storage
      });
  }, []);

  useEffect(() => {
    function handleUnauthorized() {
      setUser(null);
      setPendingToken(null);
      setPendingKind('none');
    }
    window.addEventListener('thap:unauthorized', handleUnauthorized);
    return () => window.removeEventListener('thap:unauthorized', handleUnauthorized);
  }, []);

  const finishLogin = (res: { access_token?: string; role?: string; username?: string }) => {
    setToken(res.access_token || null);
    // is_approved isn't in the login response (TokenResponse), so default to
    // true optimistically and correct it immediately below via /me -- an
    // unapproved user still can't actually do anything either way, since
    // every permission-gated endpoint enforces this server-side regardless
    // of what the UI thinks.
    const authUser = { username: res.username || '', role: res.role || '', is_approved: true };
    localStorage.setItem('thap_user', JSON.stringify(authUser));
    setUser(authUser);
    setPendingToken(null);
    setPendingKind('none');
    api.me().then((me) => {
      const fresh = { username: me.username, role: me.role, is_approved: me.is_approved };
      localStorage.setItem('thap_user', JSON.stringify(fresh));
      setUser(fresh);
    }).catch(() => {});
  };

  const login = useCallback(async (username: string, password: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.login(username, password);
      if (res.mfa_required) {
        setPendingToken(res.mfa_token || null);
        setPendingKind('mfa');
        return;
      }
      if (res.email_otp_required) {
        setPendingToken(res.email_otp_token || null);
        setPendingKind('email_otp');
        return;
      }
      finishLogin(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Login failed');
      throw e;
    } finally {
      setLoading(false);
    }
  }, []);

  const verifyPendingCode = useCallback(async (code: string) => {
    if (!pendingToken) throw new Error('No pending verification session');
    setLoading(true);
    setError(null);
    try {
      const res = pendingKind === 'mfa'
        ? await api.mfaVerifyLogin(pendingToken, code)
        : await api.verifyLoginOtp(pendingToken, code);
      finishLogin(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Invalid code');
      throw e;
    } finally {
      setLoading(false);
    }
  }, [pendingToken, pendingKind]);

  const cancelPending = useCallback(() => {
    setPendingToken(null);
    setPendingKind('none');
    setError(null);
  }, []);

  const logout = useCallback(() => {
    setToken(null);
    localStorage.removeItem('thap_user');
    setUser(null);
    setPendingToken(null);
    setPendingKind('none');
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, error, pending: pendingKind, login, verifyPendingCode, cancelPending, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}