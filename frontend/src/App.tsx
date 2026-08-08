import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { Layout } from './components/Layout';
import { Login } from './pages/Login';
import { Signup } from './pages/Signup';
import { ForgotPassword } from './pages/ForgotPassword';
import { Overview } from './pages/Overview';
import { LiveStream } from './pages/LiveStream';
import { Hunting } from './pages/Hunting';
import { Investigations } from './pages/Investigations';
import { InvestigationDetail } from './pages/InvestigationDetail';
import { AttackStories } from './pages/AttackStories';
import { Entities } from './pages/Entities';
import { ThreatIntel } from './pages/ThreatIntel';
import { AttackCoverage } from './pages/AttackCoverage';
import { Analytics } from './pages/Analytics';
import { SystemHealthPage } from './pages/SystemHealth';
import { Settings } from './pages/Settings';

function Protected({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  return <Layout>{children}</Layout>;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/signup" element={<Signup />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/" element={<Protected><Overview /></Protected>} />
      <Route path="/live" element={<Protected><LiveStream /></Protected>} />
      <Route path="/hunting" element={<Protected><Hunting /></Protected>} />
      <Route path="/investigations" element={<Protected><Investigations /></Protected>} />
      <Route path="/investigations/:id" element={<Protected><InvestigationDetail /></Protected>} />
      <Route path="/attack-stories" element={<Protected><AttackStories /></Protected>} />
      <Route path="/entities" element={<Protected><Entities /></Protected>} />
      <Route path="/threat-intel" element={<Protected><ThreatIntel /></Protected>} />
      <Route path="/attack-coverage" element={<Protected><AttackCoverage /></Protected>} />
      <Route path="/analytics" element={<Protected><Analytics /></Protected>} />
      <Route path="/system-health" element={<Protected><SystemHealthPage /></Protected>} />
      <Route path="/settings" element={<Protected><Settings /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
