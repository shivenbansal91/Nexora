import { useEffect, useState } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import AppLayout from './layouts/AppLayout';
import LoginPage from './pages/Login/LoginPage';
import Dashboard from './pages/Dashboard/Dashboard';
import IncidentsList from './pages/Incidents/IncidentsList';
import LiveActivity from './pages/LiveActivity/LiveActivity';
import CorrelationPage from './pages/Correlation/CorrelationPage';
import AnalyticsPage from './pages/Analytics/AnalyticsPage';
import InfrastructurePage from './pages/Infrastructure/InfrastructurePage';
import { LiveProvider } from './live/LiveContext';
import { api } from './api/client';
import './index.css';

function WorkspaceRoutes() {
  const [authenticated, setAuthenticated] = useState<boolean | null>(null);
  const location = useLocation();
  const { pathname, search } = location;
  const requestedPath = location.state?.returnTo;
  const returnTo = typeof requestedPath === 'string' && /^\/(dashboard|incidents|live|correlation|analytics|infrastructure)(\?|$)/.test(requestedPath)
    ? requestedPath : '/dashboard';

  useEffect(() => {
    let active = true;
    api.session().then(result => { if (active) setAuthenticated(result.authenticated); })
      .catch(() => { if (active) setAuthenticated(false); });
    const signedOut = () => setAuthenticated(false);
    window.addEventListener('nexora-session-ended', signedOut);
    return () => { active = false; window.removeEventListener('nexora-session-ended', signedOut); };
  }, []);

  if (authenticated === null) return <main className="p-8 text-sm" role="status">Checking your Nexora session…</main>;
  if (!authenticated) {
    if (pathname === '/' || pathname === '/login' || pathname === '/signup') {
      return <LoginPage key={pathname} signup={pathname === '/signup'} onLogin={() => setAuthenticated(true)}/>;
    }
    return <Navigate to="/login" replace state={{ returnTo: pathname + search }}/>;
  }

  return <Routes>
    <Route path="/login" element={<Navigate to={returnTo} replace/>}/>
    <Route path="/signup" element={<Navigate to={returnTo} replace/>}/>
    <Route element={<LiveProvider><AppLayout onSignedOut={() => setAuthenticated(false)}/></LiveProvider>}>
      <Route index element={<Navigate to="/dashboard" replace/>}/>
      <Route path="dashboard" element={<Dashboard/>}/>
      <Route path="live" element={<LiveActivity/>}/>
      <Route path="correlation" element={<CorrelationPage/>}/>
      <Route path="incidents" element={<IncidentsList/>}/>
      <Route path="analytics" element={<AnalyticsPage/>}/>
      <Route path="infrastructure" element={<InfrastructurePage/>}/>
      <Route path="*" element={<Navigate to="/dashboard" replace/>}/>
    </Route>
  </Routes>;
}

export default function App() {
  return <BrowserRouter><WorkspaceRoutes/></BrowserRouter>;
}
