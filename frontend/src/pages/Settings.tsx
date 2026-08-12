import { useEffect, useState, type FormEvent } from 'react';
import { ShieldCheck, ShieldOff, Copy, UserPlus } from 'lucide-react';
import { api } from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { AdminUser } from '../lib/types';

export function Settings() {
  const { user } = useAuth();
  const [summary, setSummary] = useState<any>(null);
  const [me, setMe] = useState<{ mfa_enabled: boolean } | null>(null);
  const [setupData, setSetupData] = useState<{ secret: string; provisioning_uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [mfaBusy, setMfaBusy] = useState(false);
  const [showDisableConfirm, setShowDisableConfirm] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableError, setDisableError] = useState<string | null>(null);

  const isAdmin = user?.role === 'ADMIN';
  const [users, setUsers] = useState<AdminUser[] | null>(null);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState('VIEWER');
  const [createBusy, setCreateBusy] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [approveBusyId, setApproveBusyId] = useState<string | null>(null);

  function refreshUsers() {
    if (!isAdmin) return;
    api.listUsers().then(setUsers).catch((e) => setUsersError(e instanceof Error ? e.message : 'Failed to load users'));
  }

  async function approveUser(id: string) {
    setApproveBusyId(id);
    try {
      await api.approveUser(id);
      refreshUsers();
    } catch (e) {
      setUsersError(e instanceof Error ? e.message : 'Failed to approve user');
    } finally {
      setApproveBusyId(null);
    }
  }

  async function createUser(e: FormEvent) {
    e.preventDefault();
    setCreateBusy(true);
    setCreateError(null);
    try {
      await api.registerUser({ username: newUsername, email: newEmail, password: newPassword, role: newRole });
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      setNewRole('VIEWER');
      refreshUsers();
    } catch (e) {
      setCreateError(e instanceof Error ? e.message : 'Failed to create user');
    } finally {
      setCreateBusy(false);
    }
  }

  function refreshMe() {
    api.me().then(setMe);
  }

  useEffect(() => {
    api.dashboardSummary().then(setSummary);
    refreshMe();
    refreshUsers();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function startSetup() {
    setMfaError(null);
    const res = await api.mfaSetup();
    setSetupData(res);
  }

  async function confirmEnable() {
    setMfaBusy(true);
    setMfaError(null);
    try {
      await api.mfaEnable(code);
      setSetupData(null);
      setCode('');
      refreshMe();
    } catch (e) {
      setMfaError(e instanceof Error ? e.message : 'Invalid code');
    } finally {
      setMfaBusy(false);
    }
  }

  async function disableMfa() {
    setMfaBusy(true);
    setDisableError(null);
    try {
      await api.mfaDisable(disablePassword);
      setShowDisableConfirm(false);
      setDisablePassword('');
      refreshMe();
    } catch (e) {
      setDisableError(e instanceof Error ? e.message : 'Incorrect password');
    } finally {
      setMfaBusy(false);
    }
  }

  function copySecret() {
    if (setupData) navigator.clipboard.writeText(setupData.secret);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-lg font-semibold text-ink">Settings</h1>
        <p className="text-sm text-muted">Account and platform configuration.</p>
      </div>

      <div className="rounded-lg border border-hairline bg-panel p-5">
        <h2 className="mb-3 text-sm font-medium text-ink">Account</h2>
        <div className="space-y-1 text-sm">
          <div className="flex justify-between"><span className="text-muted">Username</span><span className="font-mono text-ink">{user?.username}</span></div>
          <div className="flex justify-between"><span className="text-muted">Role</span><span className="font-mono text-ink">{user?.role}</span></div>
        </div>
      </div>

      <div className="rounded-lg border border-hairline bg-panel p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-medium text-ink">Multi-Factor Authentication</h2>
          {me && (
            <span className={`flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-mono ${me.mfa_enabled ? 'bg-signal/15 text-signal' : 'bg-panel-raised text-muted'}`}>
              {me.mfa_enabled ? <ShieldCheck size={12} /> : <ShieldOff size={12} />}
              {me.mfa_enabled ? 'ENABLED' : 'DISABLED'}
            </span>
          )}
        </div>

        {me?.mfa_enabled ? (
          <div className="space-y-3">
            <p className="text-sm text-muted">
              Your account is protected with an authenticator-app TOTP code on every login.
            </p>
            {!showDisableConfirm ? (
              <button
                onClick={() => setShowDisableConfirm(true)}
                className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-1.5 text-xs font-mono text-threat-critical hover:bg-threat-critical/20"
              >
                Disable MFA
              </button>
            ) : (
              <div className="space-y-2 rounded border border-threat-critical/30 bg-threat-critical/5 p-3">
                <p className="text-xs text-muted">Confirm your password to disable MFA.</p>
                <input
                  type="password"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  placeholder="Current password"
                  className="w-full rounded border border-hairline bg-panel-raised px-2 py-1 text-xs text-ink outline-none"
                />
                {disableError && <p className="text-xs text-threat-critical">{disableError}</p>}
                <div className="flex gap-2">
                  <button
                    onClick={disableMfa}
                    disabled={mfaBusy || !disablePassword}
                    className="rounded border border-threat-critical/30 bg-threat-critical/10 px-3 py-1.5 text-xs font-mono text-threat-critical hover:bg-threat-critical/20 disabled:opacity-50"
                  >
                    {mfaBusy ? 'Disabling…' : 'Confirm Disable'}
                  </button>
                  <button
                    onClick={() => { setShowDisableConfirm(false); setDisablePassword(''); setDisableError(null); }}
                    className="rounded border border-hairline px-3 py-1.5 text-xs text-muted hover:bg-panel-raised"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            )}
          </div>
        ) : !setupData ? (
          <div className="space-y-3">
            <p className="text-sm text-muted">
              Add a second factor (Google Authenticator, Authy, etc.) to protect this account.
            </p>
            <button
              onClick={startSetup}
              className="rounded bg-signal/15 px-3 py-1.5 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25"
            >
              Set Up MFA
            </button>
          </div>
        ) : (
          <div className="space-y-4">
            <div>
              <p className="mb-2 text-sm text-ink">
                Add this key to your authenticator app manually (Account name: <span className="font-mono">{user?.username}</span>):
              </p>
              <div className="flex items-center gap-2 rounded bg-panel-raised p-3">
                <code className="flex-1 break-all font-mono text-sm text-signal">{setupData.secret}</code>
                <button onClick={copySecret} className="rounded p-1.5 text-muted hover:bg-hairline hover:text-ink" aria-label="Copy secret">
                  <Copy size={14} />
                </button>
              </div>
              <p className="mt-2 text-xs text-dim">
                Choose "Enter setup key manually" / "Time-based" in your authenticator app. This secret is never sent anywhere except this browser and THAP's backend — avoid pasting it into third-party QR generators.
              </p>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">ENTER THE 6-DIGIT CODE TO CONFIRM</label>
              <div className="flex gap-2">
                <input
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  className="w-40 rounded border border-hairline bg-panel-raised px-3 py-2 text-center font-mono text-lg tracking-[0.4em] text-ink outline-none focus:border-signal"
                  inputMode="numeric"
                  maxLength={6}
                />
                <button
                  onClick={confirmEnable}
                  disabled={mfaBusy || code.length !== 6}
                  className="rounded bg-signal/15 px-4 py-2 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25 disabled:opacity-50"
                >
                  {mfaBusy ? 'Confirming…' : 'Confirm & Enable'}
                </button>
              </div>
              {mfaError && <p className="mt-2 text-xs text-threat-critical">{mfaError}</p>}
            </div>

            <button onClick={() => setSetupData(null)} className="text-xs text-muted hover:text-ink">
              Cancel
            </button>
          </div>
        )}
      </div>

      {isAdmin && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <h2 className="mb-3 text-sm font-medium text-ink">User Management</h2>

          {usersError && <p className="mb-3 text-xs text-threat-critical">{usersError}</p>}

          <div className="mb-4 overflow-hidden rounded border border-hairline">
            <table className="w-full text-left text-xs">
              <thead className="bg-panel-raised text-muted">
                <tr>
                  <th className="px-3 py-2 font-mono font-normal">Username</th>
                  <th className="px-3 py-2 font-mono font-normal">Email</th>
                  <th className="px-3 py-2 font-mono font-normal">Role</th>
                  <th className="px-3 py-2 font-mono font-normal">MFA</th>
                  <th className="px-3 py-2 font-mono font-normal">Status</th>
                </tr>
              </thead>
              <tbody>
                {users?.length ? users.map((u) => (
                  <tr key={u.id} className="border-t border-hairline/50">
                    <td className="px-3 py-2 font-mono text-ink">{u.username}</td>
                    <td className="px-3 py-2 text-muted">{u.email}</td>
                    <td className="px-3 py-2 font-mono text-signal">{u.role}</td>
                    <td className="px-3 py-2 text-muted">{u.mfa_enabled ? 'ON' : 'OFF'}</td>
                    <td className="px-3 py-2">
                      {u.is_approved ? (
                        <span className="text-muted">Active</span>
                      ) : (
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-threat-high/15 px-1.5 py-0.5 font-mono text-threat-high">PENDING</span>
                          <button
                            type="button"
                            disabled={approveBusyId === u.id}
                            onClick={() => approveUser(u.id)}
                            className="rounded border border-hairline px-2 py-0.5 text-ink hover:bg-panel-raised disabled:opacity-50"
                          >
                            {approveBusyId === u.id ? 'Approving…' : 'Approve'}
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                )) : (
                  <tr><td className="px-3 py-2 text-muted" colSpan={5}>{users === null ? 'Loading…' : 'No users yet.'}</td></tr>
                )}
              </tbody>
            </table>
          </div>

          <form onSubmit={createUser} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">USERNAME</label>
                <input
                  value={newUsername} onChange={(e) => setNewUsername(e.target.value)} required
                  className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">EMAIL</label>
                <input
                  type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} required
                  className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">PASSWORD</label>
                <input
                  type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)}
                  required minLength={8}
                  className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-mono tracking-wide text-muted">ROLE</label>
                <select
                  value={newRole} onChange={(e) => setNewRole(e.target.value)}
                  className="w-full rounded border border-hairline bg-panel-raised px-3 py-2 text-sm text-ink outline-none focus:border-signal"
                >
                  <option value="VIEWER">VIEWER</option>
                  <option value="SOC_ANALYST">SOC_ANALYST</option>
                  <option value="THREAT_HUNTER">THREAT_HUNTER</option>
                  <option value="ADMIN">ADMIN</option>
                </select>
              </div>
            </div>
            {createError && <p className="text-xs text-threat-critical">{createError}</p>}
            <button
              type="submit"
              disabled={createBusy}
              className="flex items-center gap-2 rounded bg-signal/15 px-4 py-2 text-xs font-mono text-signal ring-1 ring-signal/30 hover:bg-signal/25 disabled:opacity-50"
            >
              <UserPlus size={13} /> {createBusy ? 'Creating…' : 'Create User'}
            </button>
          </form>
        </div>
      )}

      {summary && (
        <div className="rounded-lg border border-hairline bg-panel p-5">
          <h2 className="mb-3 text-sm font-medium text-ink">Platform Mode</h2>
          <div className="space-y-1 text-sm">
            <div className="flex justify-between"><span className="text-muted">Data Mode</span><span className="font-mono text-signal">{summary.data_mode}</span></div>
            <div className="flex justify-between"><span className="text-muted">Sanitization Mode</span><span className="font-mono text-signal">{summary.sanitization_mode}</span></div>
          </div>
          <p className="mt-3 text-xs text-dim">
            These are set via DATA_MODE / SANITIZATION_MODE environment variables on the backend — not editable from the UI in this build.
          </p>
        </div>
      )}
    </div>
  );
}
