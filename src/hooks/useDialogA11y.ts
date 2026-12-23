import { useEffect, useRef } from 'react';

const activeDialogStack: symbol[] = [];

/**
 * Shared dialog accessibility hook:
 * - Closes only the topmost mounted dialog when Escape is pressed (capture phase)
 * - Prevents parent listeners from simultaneously closing underlying drawers/views
 * - Restores keyboard focus to the triggering element when the dialog closes
 */
export function useDialogA11y(
  open: boolean,
  onClose: () => void,
  options?: { disabled?: boolean }
) {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const disabledRef = useRef(Boolean(options?.disabled));
  disabledRef.current = Boolean(options?.disabled);

  useEffect(() => {
    if (!open) return;
    const id = Symbol('dialog');
    const prevFocused = document.activeElement as HTMLElement | null;
    activeDialogStack.push(id);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (activeDialogStack[activeDialogStack.length - 1] !== id) return;
      if (disabledRef.current) {
        e.stopPropagation();
        return;
      }
      e.preventDefault();
      e.stopPropagation();
      onCloseRef.current();
    };

    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.removeEventListener('keydown', onKeyDown, true);
      const idx = activeDialogStack.lastIndexOf(id);
      if (idx >= 0) activeDialogStack.splice(idx, 1);
      if (prevFocused && typeof prevFocused.focus === 'function') {
        prevFocused.focus();
      }
    };
  }, [open]);
}
