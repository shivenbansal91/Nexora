import { useState, type FormEvent } from 'react';
import { ArrowRight, Eye, EyeOff, FileText, Globe2, Layers3, LockKeyhole, Mail, Server, Share2, ShieldAlert, UserRound, Video } from 'lucide-react';
import { api } from '../../api/client';
import './login.css';

const features = [
  { Icon: Video, title: 'Live Monitoring', detail: 'Real-time simulated event streams' },
  { Icon: Share2, title: 'Incident Correlation', detail: 'Automatically link related events' },
  { Icon: Layers3, title: 'Evidence Chain', detail: 'Reconstruct an attack timeline' },
];

const nodes = [
  { Icon: Globe2, x: 30, y: 15, color: 'purple', label: '192.0.2.49', detail: 'External IP (source)' },
  { Icon: UserRound, x: 18, y: 53, color: 'blue', label: 'HR_LAPTOP_03', detail: 'Endpoint' },
  { Icon: ShieldAlert, x: 57, y: 37, color: 'red', label: 'Authentication Error', detail: 'Unusual login attempts' },
  { Icon: Server, x: 82, y: 57, color: 'red', label: 'payload.exe', detail: 'Suspicious process' },
  { Icon: FileText, x: 54, y: 78, color: 'red', label: 'auth_log_2024.json', detail: 'Log evidence' },
];

function Brand() {
  return <div className="login-brand"><span className="login-mark" aria-hidden="true">N</span><div><strong>Nexora</strong><span>AI Security Platform</span></div></div>;
}

function EvidenceIllustration() {
  return <figure className="login-diagram" aria-label="Illustrative example of related security events">
    <svg className="login-orbits" viewBox="0 0 100 100" aria-hidden="true">
      <defs><linearGradient id="login-link" x1="0" x2="1" y1="0" y2="1" gradientUnits="objectBoundingBox"><stop stopColor="#8351ec"/><stop offset="1" stopColor="#ef3b59"/></linearGradient></defs>
      <circle cx="50" cy="52" r="49"/><circle cx="50" cy="52" r="37"/>
      <g className="login-connections" stroke="url(#login-link)"><path d="M30 15 Q33 35 18 53"/><path d="M30 15 Q43 20 57 37 Q68 17 30 15"/><path d="M30 15 Q87 31 82 57"/><path d="M57 37 Q65 62 54 78"/></g>
      {[ [55,3], [87,19], [81,89], [15,88] ].map(([x,y]) => <circle className="login-orbit-dot" key={x} cx={x} cy={y} r="1"/>)}
    </svg>
    {nodes.map(({ Icon, x, y, color, label, detail }) => <div key={label} className={`login-node login-node--${color}`} style={{ left: `${x}%`, top: `${y}%` }}>
      <span className="login-node-icon"><Icon aria-hidden="true"/></span><strong>{label}</strong><small>{detail}</small>
    </div>)}
    <figcaption>Illustrative evidence chain</figcaption>
  </figure>;
}

export default function LoginPage({ onLogin }: { onLogin: () => void }) {
  const [showPassword, setShowPassword] = useState(false);
  const [showRecovery, setShowRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    setError('');
    setBusy(true);
    try {
      await api.login(String(values.get('email')), String(values.get('password')), values.has('remember'));
      onLogin();
    } catch (failure) {
      setError(failure instanceof TypeError ? 'Cannot reach Nexora. Check that the local server is running.' : (failure as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return <main className="login-page">
    <svg className="login-waves" viewBox="0 0 1600 900" preserveAspectRatio="none" aria-hidden="true">
      <defs><linearGradient id="login-wave-fill" x2="1" y2="1"><stop stopColor="#ebe4ff" stopOpacity=".35"/><stop offset="1" stopColor="#a886f1" stopOpacity=".46"/></linearGradient></defs>
      <path fill="url(#login-wave-fill)" d="M1600 0H1418c-63 94-111 100-197 139 124 24 202-22 243-82 42-59 76-59 136-57Z"/>
      <path fill="url(#login-wave-fill)" d="M0 900v-20c115-95 213-106 312-51 128 72 225 67 351-3 120-65 202-65 317-15 138 61 259 102 398 29 85-46 154-11 222-87v147Z"/>
      <path fill="#b394f4" opacity=".2" d="M975 900c154-116 274-85 396-56 109 26 175-14 229-107v163Z"/>
    </svg>
    <div className="login-shell">
      <header><Brand/></header>
      <div className="login-layout">
        <section className="login-intro" aria-labelledby="login-intro-title">
          <h1 id="login-intro-title">See what <span>others <em>miss.</em></span></h1>
          <p>AI-powered security monitoring, incident correlation, and evidence reconstruction — all in one platform.</p>
          <ul>{features.map(({ Icon, title, detail }) => <li key={title}>
            <span className="login-feature-icon"><Icon aria-hidden="true"/></span><div><strong>{title}</strong><span>{detail}</span></div>
          </li>)}</ul>
        </section>
        <EvidenceIllustration/>
        <section className="login-card" aria-labelledby="login-title">
          <Brand/>
          <h2 id="login-title">Welcome Back</h2>
          <p className="login-subtitle">Sign in to your Nexora account</p>
          <form onSubmit={submit}>
            <label className="login-input"><Mail aria-hidden="true"/><span className="sr-only">Email</span><input name="email" type="email" placeholder="Email" autoComplete="username" maxLength={254} required/></label>
            <div className="login-input"><LockKeyhole aria-hidden="true"/><label className="sr-only" htmlFor="login-password">Password</label><input id="login-password" name="password" type={showPassword ? 'text' : 'password'} placeholder="Password" autoComplete="current-password" maxLength={128} required/>
              <button type="button" aria-label={showPassword ? 'Hide password' : 'Show password'} onClick={() => setShowPassword(!showPassword)}>{showPassword ? <Eye aria-hidden="true"/> : <EyeOff aria-hidden="true"/>}</button>
            </div>
            <div className="login-options"><label><input type="checkbox" name="remember"/>Remember me</label><button type="button" aria-expanded={showRecovery} aria-controls="login-recovery" onClick={() => setShowRecovery(!showRecovery)}>Forgot password?</button></div>
            <p id="login-recovery" hidden={!showRecovery} className="login-help">Stop the local server and run <strong>run.bat --reset-account</strong> from the project folder, then start Nexora again.</p>
            {error && <p className="login-error" role="alert">{error}</p>}
            <button className="login-submit" type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Log In'}<ArrowRight aria-hidden="true"/></button>
          </form>
        </section>
      </div>
    </div>
  </main>;
}
