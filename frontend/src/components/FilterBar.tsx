import { useId, useRef, useState, type ReactNode } from 'react';
import { ListFilter, X } from 'lucide-react';

type Choice = { label: string; value: string; clear: () => void };

/** Choices describe the displayed results. An unsubmitted search is still a draft. */
export function FilterBar({
  children,
  more,
  choices,
  className = '',
}: {
  children: ReactNode;
  more?: ReactNode;
  choices: Choice[];
  className?: string;
}) {
  const id = useId();
  const row = useRef<HTMLDivElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const applied = choices.filter(({ value }) => value);
  return (
    <div className={`g-filters ${className}`}>
      <div className="g-filter-row" ref={row}>
        {children}
        {more && (
          <button
            type="button"
            ref={toggle}
            className="g-btn-secondary"
            aria-expanded={open}
            aria-controls={id}
            onClick={() => setOpen(!open)}
          >
            <ListFilter size={16} strokeWidth={1.5} aria-hidden />
            Filter
            {applied.length > 0 && <span className="g-tab-count">{applied.length}</span>}
          </button>
        )}
      </div>
      {more && (
        <div
          id={id}
          hidden={!open}
          className="g-filter-more"
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              event.stopPropagation();
              setOpen(false);
              toggle.current?.focus();
            }
          }}
        >
          {more}
        </div>
      )}
      {applied.length > 0 && (
        <div className="g-filter-chips" role="group" aria-label="Applied filters">
          {applied.map(({ label, value, clear }) => (
            <button
              type="button"
              key={label}
              aria-label={`Remove ${label}: ${value}`}
              onClick={() => {
                (toggle.current ?? row.current?.querySelector('input'))?.focus();
                clear();
              }}
            >
              <span>{label}: {value}</span>
              <X size={14} aria-hidden className="shrink-0" />
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
