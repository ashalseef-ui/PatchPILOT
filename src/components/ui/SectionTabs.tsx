interface SectionTabItem<T extends string> {
  id: T;
  label: string;
  count?: number;
}

/**
 * Adaptive section tab bar whose structural appearance responds to the active design style
 * (underline hairlines, segmented frosted pills, boxed HUD tabs, or solid high-contrast blocks).
 */
export function SectionTabs<T extends string>({
  tabs,
  active,
  onChange,
  ariaLabel = 'Section navigation',
}: {
  tabs: Array<SectionTabItem<T>>;
  active: T;
  onChange: (next: T) => void;
  ariaLabel?: string;
}) {
  return (
    <nav
      aria-label={ariaLabel}
      className="pp-tabs flex items-center gap-4 border-b border-[var(--pp-border)] overflow-x-auto no-print"
    >
      {tabs.map((tab) => {
        const isActive = tab.id === active;
        return (
          <button
            key={tab.id}
            type="button"
            onClick={() => onChange(tab.id)}
            aria-current={isActive ? 'page' : undefined}
            className={`pp-tab relative pb-2 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
              isActive
                ? 'pp-tab-active text-[var(--pp-text)]'
                : 'text-[var(--pp-text-muted)] hover:text-[var(--pp-text)]'
            }`}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && tab.count > 0 && (
              <span
                className={`pp-tab-count ml-1.5 font-mono text-[11px] tabular-nums ${
                  isActive ? 'font-semibold' : 'text-[var(--pp-text-subtle)]'
                }`}
                style={isActive ? { color: 'var(--nw-accent-text)' } : undefined}
              >
                {tab.count}
              </span>
            )}
            {isActive && (
              <span
                aria-hidden="true"
                className="pp-tab-indicator absolute inset-x-0 -bottom-px h-0.5 rounded-full"
                style={{ backgroundColor: 'var(--nw-accent)' }}
              />
            )}
          </button>
        );
      })}
    </nav>
  );
}
