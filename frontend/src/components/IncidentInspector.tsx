import { ArrowRight, ShieldAlert } from 'lucide-react';
import { Link } from 'react-router-dom';
import type { EvidenceRow, Incident } from '../types/nexora';
import EvidencePicker from './EvidencePicker';

export default function IncidentInspector({ incident, entity, evidence, selected, onSelect }: {
  incident?: Incident | null;
  entity?: { id: string; label: string; kind: string };
  evidence: EvidenceRow[];
  selected?: EvidenceRow;
  onSelect: (id: string) => void;
}) {
  const metadata = selected && incident?.events.find(event => event.id === selected.id)?.metadata;

  return <aside className="entity-inspector" aria-label="Incident details" data-severity={incident?.severity}>
    <header className="inspector-heading">
      <div className="inspector-status"><ShieldAlert size={14} aria-hidden="true" />{incident ? `${incident.severity} severity` : 'Monitoring simulation'}</div>
      <h3>{incident?.attack_type.replaceAll('_', ' ') ?? 'Incident details'}</h3>
      <p>{incident?.description ?? 'The inspector shows evidence when the correlation engine reconstructs an incident.'}</p>
    </header>

    {incident && <>
      <dl className="inspector-facts">
        <div className="inspector-score"><dt>Evidence score</dt><dd>{Math.round(incident.confidence * 100)}<span>/100</span></dd></div>
        <div><dt>Related events</dt><dd>{incident.events.length}</dd></div>
        <div><dt>First seen</dt><dd><time dateTime={incident.timeline.started_at}>{new Date(incident.timeline.started_at).toLocaleTimeString()}</time></dd></div>
      </dl>

      {entity && <section className="node-evidence" aria-label="Selected entity evidence">
        <div className="node-evidence-heading"><h4>{entity.label}</h4><p>{entity.kind}</p></div>
        {selected && <EvidencePicker key={`${incident.id}:${entity.id}`} events={evidence} selected={selected} onSelect={onSelect} />}
        <div className="node-evidence-detail" aria-live="polite">
          <p>{selected?.reason ?? 'Linked through the same incident.'}</p>
          {metadata && Object.keys(metadata).length > 0 && <dl className="node-metadata">
            {Object.entries(metadata).map(([label, value]) => (
              <div key={label}><dt>{label.replaceAll('_', ' ')}</dt><dd>{String(value)}</dd></div>
            ))}
          </dl>}
        </div>
      </section>}

      <footer className="inspector-footer">
        <p>Evidence score estimates the strength of the linked evidence.</p>
        <Link className="investigate-link" to={`/incidents?incident=${encodeURIComponent(incident.id)}`}>Investigate <ArrowRight size={16} aria-hidden="true" /></Link>
      </footer>
    </>}
  </aside>;
}
