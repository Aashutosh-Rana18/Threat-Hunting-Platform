import { type ReactNode } from 'react';
import { NavLink } from 'react-router-dom';
import {
  LayoutGrid, Radio, Crosshair, ShieldAlert, GitBranch, Share2, Database,
  ShieldCheck, LineChart, HeartPulse, Settings, LogOut,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { LiveDot } from './ThreatScore';

const ALL_NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutGrid, roles: null },
  { to: '/live', label: 'Live Hunting', icon: Radio, roles: null },
  { to: '/hunting', label: 'Hunt Workspace', icon: Crosshair, roles: ['THREAT_HUNTER', 'ADMIN'] },
  { to: '/investigations', label: 'Investigations', icon: ShieldAlert, roles: null },
  { to: '/attack-stories', label: 'Attack Stories', icon: GitBranch, roles: null },
  { to: '/entities', label: 'Entity Graph', icon: Share2, roles: null },
  { to: '/threat-intel', label: 'Threat Intelligence', icon: Database, roles: null },
  { to: '/attack-coverage', label: 'ATT&CK Coverage', icon: ShieldCheck, roles: null },
  { to: '/analytics', label: 'Analytics', icon: LineChart, roles: null },
  { to: '/system-health', label: 'System Health', icon: HeartPulse, roles: null },
];

export function Layout({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const navItems = ALL_NAV_ITEMS.filter((item) => !item.roles || (user && item.roles.includes(user.role)));

  return (
    <div className="flex flex-col md:flex-row h-screen bg-void">
      <aside className="flex w-full md:w-60 shrink-0 flex-col border-r border-hairline bg-panel">
        <div className="flex items-center gap-2 border-b border-hairline px-5 py-4">
          <div className="flex h-8 w-8 items-center justify-center rounded bg-signal/15 ring-1 ring-signal/30">
            <ShieldAlert size={16} className="text-signal" />
          </div>
          <div>
            <div className="font-mono text-sm font-semibold leading-none text-ink">SentinelHunt</div>
            <div className="mt-0.5 text-[10px] font-mono tracking-wider text-muted">THAP v0.1</div>
          </div>
        </div>

        <nav className="flex md:block md:flex-1 whitespace-nowrap space-y-0.5 overflow-auto px-2 py-3">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded px-3 py-2 text-sm transition-colors ${
                  isActive
                    ? 'bg-signal/10 text-signal font-medium'
                    : 'text-muted hover:bg-panel-raised hover:text-ink'
                }`
              }
            >
              <Icon size={16} strokeWidth={2} />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-hairline px-3 py-3">
          <div className="flex items-center justify-between rounded px-2 py-1.5">
            <div className="min-w-0">
              <div className="truncate text-sm text-ink">{user?.username}</div>
              <div className="text-[10px] font-mono tracking-wide text-muted">{user?.role}</div>
            </div>
            <button
              onClick={logout}
              className="rounded p-1.5 text-muted hover:bg-panel-raised hover:text-threat-critical"
              aria-label="Log out"
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex flex-1 flex-col overflow-hidden">
        <header className="flex items-center justify-between border-b border-hairline bg-panel px-6 py-3">
          <div className="flex items-center gap-2 text-xs font-mono text-muted">
            <LiveDot />
            <span className="tracking-wide text-threat-critical">LIVE MODE</span>
            <span className="text-hairline">·</span>
            <span>real endpoint telemetry — production-relevant data</span>
          </div>
          <NavLink to="/settings" className="text-muted hover:text-ink">
            <Settings size={16} />
          </NavLink>
        </header>
        {user && !user.is_approved && (
          <div className="border-b border-threat-high/30 bg-threat-high/10 px-6 py-2 text-xs text-threat-high">
            Your account is pending approval by an administrator of your organization. You can browse but
            most data is hidden until you're approved.
          </div>
        )}
        <main className="flex-1 overflow-y-auto p-3 md:p-6">{children}</main>
      </div>
    </div>
  );
}