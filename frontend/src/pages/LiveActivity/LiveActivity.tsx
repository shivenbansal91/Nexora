import React, { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { useLive } from '../../live/LiveContext';
import { toAttackEvent } from '../../live/useChoreography';
import type { AttackEvent } from '../../engine/attackEngine';

type Sev = AttackEvent['severity'];

const SEV_CONFIG: Record<Sev, { label: string; color: string; bg: string; dot: string }> = {
  critical: { label: 'Threat',     color: 'text-rose-600',   bg: 'bg-rose-50',   dot: 'bg-rose-500' },
  high:     { label: 'Anomaly',    color: 'text-amber-600',  bg: 'bg-amber-50',  dot: 'bg-amber-500' },
  medium:   { label: 'Suspicious', color: 'text-violet-600', bg: 'bg-violet-50', dot: 'bg-violet-500' },
  info:     { label: 'Normal',     color: 'text-slate-500',  bg: 'bg-slate-100', dot: 'bg-slate-400' },
};

const FILTERS: (Sev | 'all')[] = ['all', 'critical', 'high', 'medium', 'info'];

const LiveActivityPage: React.FC = () => {
  const { events, connected, injectAttack } = useLive();
  const [filter, setFilter] = useState<Sev | 'all'>('all');
  const [expanded, setExpanded] = useState<string | null>(null);

  const rows = events.map((e) => ({ raw: e, ev: toAttackEvent(e) }));
  const filtered = filter === 'all' ? rows : rows.filter((r) => r.ev.severity === filter);

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-8 py-8">
      <div className="border-b border-slate-200 pb-4">
        <div className="flex items-end justify-between flex-wrap gap-3">
          <div>
            <h1 className="text-3xl font-serif italic text-slate-900 font-normal">Live Event Stream</h1>
            <p className="text-sm text-slate-600 mt-1">Simulated events processed by the detection engine. Flagged events feed the correlation engine.</p>
            <div className="flex items-center gap-2 mt-2">
              <span className="relative flex h-2 w-2">
                <span className={`absolute inline-flex h-full w-full rounded-full ${connected ? 'bg-emerald-400 animate-ping' : 'bg-slate-300'} opacity-75`} />
                <span className={`relative inline-flex rounded-full h-2 w-2 ${connected ? 'bg-emerald-500' : 'bg-slate-400'}`} />
              </span>
              <span className="text-xs text-slate-600">
                {connected ? 'Streaming' : 'Reconnecting…'}
              </span>
            </div>
          </div>
          <button onClick={() => injectAttack()} disabled={!connected}
            className="px-4 py-2 rounded-xl text-[12px] font-semibold bg-slate-900 text-white hover:bg-slate-700 transition disabled:opacity-50">
            Inject Random Attack
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 mt-4" role="group" aria-label="Filter events by severity">
          {FILTERS.map((f) => (
            <button key={f} onClick={() => setFilter(f)}
              aria-pressed={filter === f}
              className={`min-h-8 px-3 py-1 rounded-full text-[11px] font-semibold capitalize transition ${
                filter === f ? 'bg-slate-900 text-white' : 'bg-slate-100/80 text-slate-500 hover:bg-slate-200'
              }`}>
              {f === 'all' ? 'All' : SEV_CONFIG[f].label}
            </button>
          ))}
        </div>
      </div>

      <div className="live-event-list bg-white/90 rounded-2xl border border-slate-200">
          <AnimatePresence initial={false}>
            {filtered.length === 0 && (
              <div className="px-6 py-10 text-center text-[13px] text-slate-400">
                {connected ? 'No events match this filter yet.' : 'Connecting to backend…'}
              </div>
            )}
            {filtered.map(({ raw, ev }) => {
              const cfg = SEV_CONFIG[ev.severity];
              const open = expanded === raw.id;
              return (
                <motion.div key={raw.id} layout
                  initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
                  className="border-b border-slate-100 last:border-0">
                  <button onClick={() => setExpanded(open ? null : raw.id)}
                    aria-expanded={open}
                    className="live-event-row w-full items-center rounded-xl px-4 py-3 text-left transition hover:bg-slate-50 sm:px-5">
                    <time dateTime={raw.timestamp} className="live-event-time font-mono text-[11px] text-slate-500">{ev.time}</time>
                    <span className={`live-event-type flex items-center gap-2 text-xs font-semibold ${cfg.color}`}>
                      <span className={`h-2 w-2 shrink-0 rounded-full ${cfg.dot}`} />{ev.label}
                    </span>
                    <span className="live-event-path font-mono text-[11px] text-slate-600" title={ev.path}>{ev.path}</span>
                    <span className="live-event-ip font-mono text-[11px] text-slate-600">{ev.ip}</span>
                    <span className="live-event-detail text-xs text-slate-600" title={ev.detail}>{ev.detail}</span>
                    {raw.flagged && (
                      <span className="live-event-flag justify-self-start rounded border border-rose-200 bg-rose-50 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700">Flagged</span>
                    )}
                  </button>
                  {open && (
                    <dl className="grid grid-cols-2 gap-3 break-words border-t border-slate-100 bg-slate-50/60 px-4 py-3 text-xs sm:px-5 md:grid-cols-4">
                      <div><dt className="text-slate-500">User</dt><dd className="mt-0.5 font-mono">{raw.user || '—'}</dd></div>
                      <div><dt className="text-slate-500">Session</dt><dd className="mt-0.5 font-mono">{raw.session || '—'}</dd></div>
                      <div><dt className="text-slate-500">Anomaly score</dt><dd className="mt-0.5 font-mono">{raw.anomaly_score ?? '—'}</dd></div>
                      <div><dt className="text-slate-500">Detector label</dt><dd className="mt-0.5 font-mono">{raw.attack_label?.replaceAll('_', ' ') ?? '—'}</dd></div>
                    </dl>
                  )}
                </motion.div>
              );
            })}
          </AnimatePresence>
      </div>
    </div>
  );
};

export default LiveActivityPage;
