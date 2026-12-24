import { X } from 'lucide-react';
import type { ReactNode } from 'react';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export function ModalShell({
  variant = 'modal',
  title,
  subtitle,
  icon,
  titleId,
  closeLabel = 'Close dialog',
  onClose,
  maxWidthClass,
  bodyClassName = 'p-3 sm:p-4 space-y-2.5',
  footer,
  children,
}: {
  variant?: 'modal' | 'drawer';
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  titleId?: string;
  closeLabel?: string;
  onClose: () => void;
  maxWidthClass?: string;
  bodyClassName?: string;
  footer?: ReactNode;
  children: ReactNode;
}) {
  const isDrawer = variant === 'drawer';
  useDialogA11y(true, onClose);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className={
        isDrawer
          ? 'fixed inset-0 z-50 flex justify-end backdrop-blur-[2px]'
          : 'fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4 backdrop-blur-[1px]'
      }
      style={{ backgroundColor: 'var(--pp-backdrop)' }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={
          isDrawer
            ? `w-full ${maxWidthClass || 'sm:max-w-2xl'} bg-[var(--pp-surface-elevated)] h-full border-l border-[var(--pp-border)] flex flex-col shadow-xl text-xs`
            : `w-full ${maxWidthClass || 'max-w-lg'} rounded-lg bg-[var(--pp-surface-elevated)] border border-[var(--pp-border)] flex flex-col max-h-[94vh] max-h-[94dvh] sm:max-h-[88dvh] shadow-xl text-xs`
        }
      >
        <div
          className={`flex items-start justify-between gap-3 border-b border-[var(--pp-border)] shrink-0 ${
            isDrawer ? 'px-4 py-3 sm:px-5 sm:py-3.5' : 'px-3.5 py-2.5 sm:px-4 sm:py-3'
          }`}
        >
          <div className="min-w-0">
            <h3
              id={titleId}
              className="text-base font-semibold text-[var(--pp-text)] flex items-center gap-2"
            >
              {icon}
              <span>{title}</span>
            </h3>
            {subtitle && <p className="text-xs text-[var(--pp-text-muted)] mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={closeLabel}
            className="p-1.5 rounded-lg text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] shrink-0"
          >
            <X className={isDrawer ? 'w-5 h-5' : 'w-4 h-4'} />
          </button>
        </div>

        <div className={`flex-1 overflow-y-auto ${bodyClassName}`}>{children}</div>

        {footer && (
          <div
            className={`border-t border-[var(--pp-border)] bg-[var(--pp-surface-muted)] flex flex-wrap items-center justify-end gap-2 shrink-0 ${
              isDrawer ? 'px-4 py-3 sm:px-5' : 'px-3.5 py-2.5 sm:px-4 sm:py-3'
            }`}
          >
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}

export function StatCard({
  label,
  value,
  subtext,
  labelClassName = 'text-[11px] uppercase tracking-wide font-semibold text-[var(--pp-text-muted)]',
  valueClassName = 'text-[var(--pp-text)]',
  subtextClassName = 'text-[var(--pp-text-muted)]',
}: {
  label: string;
  value: ReactNode;
  subtext?: ReactNode;
  labelClassName?: string;
  valueClassName?: string;
  subtextClassName?: string;
}) {
  return (
    <div
      className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)]"
      style={{ padding: 'var(--pp-card-pad)', boxShadow: 'var(--pp-shadow-card)' }}
    >
      <div className={labelClassName}>{label}</div>
      <div className={`font-display text-2xl font-bold tabular-nums mt-1 ${valueClassName}`}>
        {value}
      </div>
      {subtext && (
        <div className={`text-[11px] mt-0.5 tabular-nums ${subtextClassName}`}>{subtext}</div>
      )}
    </div>
  );
}
