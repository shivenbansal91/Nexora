import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import { useLive } from '../../live/LiveContext';
import { Server, User, Globe, Database } from 'lucide-react';

interface Entities { users: string[]; ips: string[]; sessions: string[]; services: string[]; }

const Column: React.FC<{ title: string; icon: React.ReactNode; items: string[]; accent: string; limit?: number }> = ({ title, icon, items, accent, limit }) => (
  <section aria-label={title} className="min-w-0 bg-white/90 rounded-2xl border border-slate-200 p-4">
    <div className="flex items-center gap-2 mb-2">
      <span className={`w-7 h-7 rounded-lg flex items-center justify-center ${accent}`}>{icon}</span>
      <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
      <span className="ml-auto text-xs tabular-nums text-slate-600">{items.length.toLocaleString()}</span>
    </div>
    {limit != null && items.length > limit && <p className="mb-2 text-xs text-slate-600">Showing {limit} of {items.length.toLocaleString()}</p>}
    {items.length === 0 ? <p className="text-xs text-slate-600">None in the latest snapshot.</p> : (
      <ul className="max-h-72 overflow-auto divide-y divide-slate-100" tabIndex={0} aria-label={`${title} list`}>
        {items.slice(0, limit ?? items.length).map(it => <li key={it} className="break-all py-1.5 font-mono text-xs text-slate-700">{it}</li>)}
      </ul>
    )}
  </section>
);

const InfrastructurePage: React.FC = () => {
  const { stats, connected } = useLive();
  const [ent, setEnt] = useState<Entities | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    const load = () => api.entities().then(data => { setEnt(data); setError(false); }).catch(() => setError(true));
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  return (
    <div className="px-8 py-8 max-w-[1200px] mx-auto space-y-6">
      <div className="border-b border-slate-200/80 pb-5">
        <h1 className="text-3xl font-serif italic text-slate-900 font-normal">Infrastructure &amp; Entities</h1>
        <p className="text-sm text-slate-600 mt-1">Users, source IPs, event sources and sessions from up to 500 of the most recently stored simulator events.</p>
      </div>

      {error && <p role="status" className="text-xs text-amber-700">{ent ? 'Unable to refresh entities. Showing the last snapshot while Nexora retries.' : 'Unable to load entities. Nexora will try again.'}</p>}
      {!ent && !error && <p role="status" className="text-xs text-slate-600">Loading recent entities…</p>}
      <dl className="grid grid-cols-2 gap-3 rounded-2xl border border-slate-200 bg-white/90 p-4 md:grid-cols-4">
        <div className="min-w-0"><dt className="text-xs text-slate-600">Events processed</dt><dd className="mt-1 break-words text-lg font-semibold tabular-nums">{connected ? stats.events.toLocaleString() : '—'}</dd></div>
        <div className="min-w-0"><dt className="text-xs text-slate-600">Events in analysis window</dt><dd className="mt-1 break-words text-lg font-semibold tabular-nums">{connected ? stats.window_size.toLocaleString() : '—'}</dd></div>
        <div className="min-w-0"><dt className="text-xs text-slate-600">Flagged events</dt><dd className="mt-1 break-words text-lg font-semibold text-amber-700 tabular-nums">{connected ? stats.anomalies.toLocaleString() : '—'}</dd></div>
        <div className="min-w-0"><dt className="text-xs text-slate-600">Event stream</dt><dd className={`mt-1 break-words text-lg font-semibold ${connected ? 'text-emerald-700' : 'text-slate-600'}`}>{connected ? 'Connected' : 'Connecting'}</dd></div>
      </dl>

      {ent && <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-4">
        <Column title="Users" icon={<User className="w-4 h-4 text-blue-600" />} items={ent.users} accent="bg-blue-50" />
        <Column title="Source IPs" icon={<Globe className="w-4 h-4 text-indigo-600" />} items={ent.ips} accent="bg-indigo-50" />
        <Column title="Event sources" icon={<Server className="w-4 h-4 text-emerald-600" />} items={ent.services} accent="bg-emerald-50" />
        <Column title="Sessions" icon={<Database className="w-4 h-4 text-violet-600" />} items={ent.sessions} limit={40} accent="bg-violet-50" />
      </div>}
    </div>
  );
};

export default InfrastructurePage;
