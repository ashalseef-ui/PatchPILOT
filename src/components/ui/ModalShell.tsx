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
          ? 'fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]'
          : 'fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-2 sm:p-4'
      }
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={
          isDrawer
            ? `w-full ${maxWidthClass || 'sm:max-w-2xl'} bg-white h-full border-l border-slate-200 flex flex-col shadow-xl text-xs`
            : `w-full ${maxWidthClass || 'max-w-lg'} rounded-lg bg-white border border-slate-200 flex flex-col max-h-[94vh] max-h-[94dvh] sm:max-h-[88dvh] shadow-xl text-xs`
        }
      >
        <div
          className={`flex items-start justify-between gap-3 border-b border-slate-200 shrink-0 ${
            isDrawer ? 'px-4 py-3 sm:px-5 sm:py-3.5' : 'px-3.5 py-2.5 sm:px-4 sm:py-3'
          }`}
        >
          <div className="min-w-0">
            <h3
              id={titleId}
              className="text-base font-semibold text-slate-900 flex items-center gap-2"
            >
              {icon}
              <span>{title}</span>
            </h3>
            {subtitle && <p className="text-xs text-slate-500 mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={closeLabel}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 shrink-0"
          >
            <X className={isDrawer ? 'w-5 h-5' : 'w-4 h-4'} />
          </button>
        </div>

        <div className={`flex-1 overflow-y-auto ${bodyClassName}`}>{children}</div>

        {footer && (
          <div
            className={`border-t border-slate-200 bg-slate-50 flex flex-wrap items-center justify-end gap-2 shrink-0 ${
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
  labelClassName = 'text-[11px] uppercase tracking-wide font-semibold text-slate-500',
  valueClassName = 'text-slate-900',
  subtextClassName = 'text-slate-500',
}: {
  label: string;
  value: ReactNode;
  subtext?: ReactNode;
  labelClassName?: string;
  valueClassName?: string;
  subtextClassName?: string;
}) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-3">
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
