import { useEffect, useRef } from 'react';

/** A row of tabs. The arrow keys move between them. */
export function Tabs<Id extends string>({
  label,
  tabs,
  selected,
  onSelect,
  className = '',
}: {
  /** What the tabs are of, for screen readers. */
  label: string;
  tabs: readonly { id: Id; label: string; count?: number | string }[];
  selected: Id;
  onSelect: (id: Id) => void;
  className?: string;
}) {
  const row = useRef<HTMLDivElement>(null);
  const focused = useRef<HTMLButtonElement | null>(null);
  // If permissions or data remove the focused tab, keep the keyboard in this row.
  useEffect(() => {
    if (focused.current && !focused.current.isConnected && document.activeElement === document.body) {
      const target = row.current?.querySelector<HTMLButtonElement>('[aria-selected="true"]')
        ?? row.current?.querySelector<HTMLButtonElement>('button');
      target?.focus();
    }
  }, [tabs]);
  // On a narrow screen the row scrolls, and the selected tab can be outside of it.
  useEffect(() => {
    const tab = row.current?.querySelector<HTMLElement>('[aria-selected="true"]');
    if (row.current && tab) {
      const { left, right } = row.current.getBoundingClientRect();
      const at = tab.getBoundingClientRect();
      if (at.left < left) row.current.scrollLeft -= left - at.left;
      if (at.right > right) row.current.scrollLeft += at.right - right;
    }
  }, [selected]);
  return (
    <div
      ref={row}
      role="tablist"
      aria-label={label}
      onKeyDown={(e) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        const buttons = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
        const at = buttons.indexOf(document.activeElement as HTMLButtonElement);
        if (!step || at < 0) return;
        const next = buttons[(at + step + buttons.length) % buttons.length];
        next.focus();
        next.click();
      }}
      className={`g-tabs ${className}`}
    >
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={selected === tab.id}
          onFocus={(event) => { focused.current = event.currentTarget; }}
          onBlur={(event) => {
            const tab = event.currentTarget;
            // A background click and removal can both blur to null. Let removal finish first.
            queueMicrotask(() => {
              if (focused.current === tab && tab.isConnected && document.activeElement !== tab) {
                focused.current = null;
              }
            });
          }}
          onClick={() => onSelect(tab.id)}
          className="g-tab"
        >
          {tab.label}
          {tab.count !== undefined && <span className="g-tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}
