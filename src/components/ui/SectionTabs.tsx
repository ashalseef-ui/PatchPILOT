export interface SectionTabItem<T extends string> {
  id: T;
  label: string;
  count?: number;
}

/**
 * Clean horizontal underline tab bar for consolidated multi-panel views.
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
      className="flex items-center gap-6 border-b border-slate-200 overflow-x-auto no-print"
    >
      {tabs.map((tab) => {
        const isActive = tab.id === active;
        return (
          <button
            key={tab.id}
            type="button"
            onClick={() => onChange(tab.id)}
            aria-current={isActive ? 'page' : undefined}
            className={`relative pb-2.5 text-sm font-medium whitespace-nowrap shrink-0 transition-colors ${
              isActive
                ? 'text-slate-900'
                : 'text-slate-500 hover:text-slate-800'
            }`}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && tab.count > 0 && (
              <span
                className={`ml-1.5 font-mono text-[11px] tabular-nums ${
                  isActive ? 'text-blue-700 font-semibold' : 'text-slate-400'
                }`}
              >
                {tab.count}
              </span>
            )}
            {isActive && (
              <span
                aria-hidden="true"
                className="absolute inset-x-0 -bottom-px h-0.5 bg-blue-700 rounded-full"
              />
            )}
          </button>
        );
      })}
    </nav>
  );
}
