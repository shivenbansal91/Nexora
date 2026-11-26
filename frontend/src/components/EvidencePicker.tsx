import { useEffect, useId, useRef, type KeyboardEvent } from 'react';
import { Check, ChevronDown, Clock3 } from 'lucide-react';
import { useDismissiblePanel } from '../hooks/useDismissiblePanel';
import type { EvidenceRow } from '../types/nexora';

function EventLabel({ event }: { event: EvidenceRow }) {
  return <span className="evidence-event-label">
    <span>{event.event_type.replaceAll('_', ' ')}</span>
    <time dateTime={event.timestamp}>{new Date(event.timestamp).toLocaleTimeString()}</time>
  </span>;
}

export default function EvidencePicker({ events, selected, onSelect }: {
  events: EvidenceRow[];
  selected: EvidenceRow;
  onSelect: (id: string) => void;
}) {
  const { ref, open, close, toggle } = useDismissiblePanel();
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const listId = useId();

  useEffect(() => {
    if (open) list.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.focus();
  }, [open]);

  function moveFocus(event: KeyboardEvent<HTMLDivElement>) {
    if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return;
    const options = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="option"]'));
    const current = options.indexOf(event.target as HTMLButtonElement);
    const offset = event.key === 'ArrowUp' ? -1 : 1;
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? options.length - 1 : current + offset;
    event.preventDefault();
    options[Math.max(0, Math.min(next, options.length - 1))]?.focus();
  }

  if (events.length === 1) return <div className="evidence-picker-static">
    <Clock3 size={15} aria-hidden="true" /><EventLabel event={selected} />
  </div>;

  return <div ref={ref} className="evidence-picker">
    <button ref={button} type="button" className="evidence-picker-trigger"
      aria-label={`Related evidence event: ${selected.event_type.replaceAll('_', ' ')}`}
      aria-expanded={open} aria-controls={open ? listId : undefined} aria-haspopup="listbox"
      onClick={toggle} onKeyDown={event => {
        if (!open && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
          event.preventDefault();
          toggle();
        }
      }}>
      <Clock3 size={15} aria-hidden="true" /><EventLabel event={selected} />
      <ChevronDown className="evidence-chevron" size={15} aria-hidden="true" />
    </button>
    {open && <div id={listId} ref={list} className="evidence-options" role="listbox" aria-label="Related evidence events" onKeyDown={moveFocus}>
      {events.map(event => (
        <button key={event.id} type="button" role="option" tabIndex={-1} aria-selected={event.id === selected.id}
          onClick={() => { onSelect(event.id); close(); button.current?.focus(); }}>
          <EventLabel event={event} />
          {event.id === selected.id && <Check size={15} aria-hidden="true" />}
        </button>
      ))}
    </div>}
  </div>;
}
