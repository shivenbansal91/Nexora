import React from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ChevronRight, Shield, Target } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import { useLive } from '../../live/LiveContext';
import type { Incident, IncidentSeverity } from '../../types/nexora';

const SEV: Record<IncidentSeverity, { color: string; bg: string; border: string; text: string; label: string }> = {
  critical: { color: '#ef4444', bg: 'bg-rose-50',   border: 'border-rose-200',   text: 'text-rose-600',   label: 'Critical' },
  high:     { color: '#f59e0b', bg: 'bg-amber-50',  border: 'border-amber-200',  text: 'text-amber-600',  label: 'High' },
  medium:   { color: '#8b5cf6', bg: 'bg-violet-50', border: 'border-violet-200', text: 'text-violet-600', label: 'Medium' },
  low:      { color: '#06b6d4', bg: 'bg-cyan-50',   border: 'border-cyan-200',   text: 'text-cyan-600',   label: 'Low' },
};

const fmt = (iso: string) => {
  try { return new Date(iso).toLocaleString('en-US', { hour12: false }); } catch { return iso; }
};

const IncidentCard: React.FC<{ inc: Incident; open: boolean; onToggle: () => void }> = ({ inc, open, onToggle }) => {
  const cfg = SEV[inc.severity] ?? SEV.low;
  return (
    <motion.div layout className={`overflow-hidden rounded-2xl border bg-white/90 ${open ? 'border-indigo-200' : 'border-slate-200'}`}>
      <button onClick={onToggle} aria-expanded={open} className="w-full flex items-center gap-3 px-3 py-4 text-left hover:bg-slate-50 transition focus-visible:outline-offset-[-3px] sm:px-5">
        <span className={`w-9 h-9 rounded-xl ${cfg.bg} flex items-center justify-center shrink-0`}>
          <Shield className="w-4 h-4" style={{ color: cfg.color }} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-semibold text-sm text-slate-900 break-words min-w-0 sm:text-base">{inc.attack_pattern}</span>
            <span className={`text-[9px] font-bold uppercase px-1.5 py-0.5 rounded ${cfg.bg} ${cfg.text} border ${cfg.border}`}>{cfg.label}</span>
          </div>
          <span className="block text-xs text-slate-600 mt-1 leading-relaxed">{inc.description}</span>
          <span className="mt-1 block text-xs text-slate-600 xl:hidden">{inc.events.length} events · {Math.round(inc.confidence * 100)}/100 evidence</span>
        </div>
        <div className="hidden xl:flex items-center gap-4 text-[11px] text-slate-600 font-mono shrink-0">
          <span className="flex items-center gap-1"><Target className="w-3 h-3" /> {inc.events.length} evts</span>
          <span className="flex items-center gap-1" title="Heuristic evidence strength, not attack probability"><Shield className="w-3 h-3" /> {Math.round(inc.confidence * 100)}/100 evidence</span>
          <span className="text-indigo-600 bg-indigo-50 px-1.5 py-0.5 rounded">{inc.id}</span>
        </div>
        <ChevronRight className={`w-4 h-4 shrink-0 text-slate-400 transition-transform ${open ? 'rotate-90' : ''}`} />
      </button>

      <AnimatePresence>
        {open && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }}
            className="border-t border-slate-200 bg-slate-50/70 overflow-hidden">
            <div className="px-4 sm:px-5 py-5 grid lg:grid-cols-3 gap-5">
              {/* Evidence chain */}
              <div className="lg:col-span-2">
                <h2 className="text-sm font-semibold text-slate-800 mb-3">Reconstructed evidence chain</h2>
                <ol className="border-l border-slate-200 ml-2 space-y-3">
                  {inc.evidence.map(ev => (
                    <li key={ev.id} className="relative pl-4">
                      <span aria-hidden="true" className="absolute -left-[4px] top-1 h-2 w-2 rounded-full ring-2 ring-slate-50" style={{ background: cfg.color }} />
                      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs leading-relaxed">
                        <time dateTime={ev.timestamp} className="font-mono text-slate-600">{new Date(ev.timestamp).toLocaleTimeString('en-US', { hour12: false })}</time>
                        <span className="min-w-0 break-words font-semibold text-slate-700">{ev.reason}</span>
                        {ev.score != null && <span className="font-mono text-slate-600">score {Number(ev.score).toFixed(2)}</span>}
                      </div>
                    </li>
                  ))}
                </ol>
              </div>

              {/* Side panel */}
              <div className="min-w-0 space-y-3 lg:border-l lg:border-slate-200 lg:pl-5">
                <h2 className="text-sm font-semibold text-slate-800">Incident details</h2>
                <dl className="break-words text-xs space-y-2 text-slate-700">
                  <div><dt className="text-slate-500">First seen</dt><dd><time dateTime={inc.timeline.started_at}>{fmt(inc.timeline.started_at)}</time></dd></div>
                  <div><dt className="text-slate-500">Accounts</dt><dd>{inc.entities.users.join(', ') || '—'}</dd></div>
                  <div><dt className="text-slate-500">Source IPs</dt><dd className="font-mono">{inc.entities.ips.join(', ') || '—'}</dd></div>
                </dl>
                <div className={`rounded-xl ${cfg.bg} border ${cfg.border} p-3`}>
                  <div className="text-[9px] font-bold uppercase tracking-widest text-slate-500 mb-1">Recommended action</div>
                  <p className="text-[11px] text-slate-700 leading-relaxed">{inc.recommended_action}</p>
                </div>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
};

const IncidentsPage: React.FC = () => {
  const { incidents, injectAttack, connected } = useLive();
  const [params, setParams] = useSearchParams();
  const openId = params.get('incident');

  return (
    <div className="px-8 py-8 max-w-[1200px] mx-auto space-y-5">
      <div className="flex items-end justify-between border-b border-slate-200/80 pb-5 flex-wrap gap-3">
        <div>
          <h1 className="text-3xl font-serif italic text-slate-900 font-normal">Reconstructed Incidents</h1>
          <p className="text-sm text-slate-600 mt-1">
            {incidents.length} recorded incident{incidents.length === 1 ? '' : 's'} with linked event evidence.
          </p>
        </div>
        <button onClick={() => injectAttack()} disabled={!connected} className="px-4 py-2 rounded-xl text-[12px] font-semibold bg-slate-900 text-white hover:bg-slate-700 transition disabled:opacity-50">
          Inject Random Attack
        </button>
      </div>

      {incidents.length === 0 && (
        <div className="rounded-2xl border border-dashed border-slate-200 bg-white/60 px-6 py-12 text-center">
          <p className="text-[13px] text-slate-500">
            {connected ? 'No incidents yet — inject an attack to see one reconstructed live.' : 'Connecting to backend…'}
          </p>
        </div>
      )}

      <div className="space-y-3">
        {incidents.map((inc) => (
          <IncidentCard key={inc.id} inc={inc} open={openId === inc.id} onToggle={() => setParams(openId === inc.id ? {} : { incident: inc.id })} />
        ))}
      </div>
    </div>
  );
};

export default IncidentsPage;
