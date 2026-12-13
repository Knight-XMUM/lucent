import { useEffect, useLayoutEffect, useRef, type RefObject } from "react";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(",");

interface ModalFocusOptions {
  open: boolean;
  /** Dialog panel; Tab / Shift+Tab focus is kept inside it while open. */
  containerRef: RefObject<HTMLElement | null>;
  /** Element focused once when the dialog opens. */
  initialFocusRef: RefObject<HTMLElement | null>;
  onEscape: () => void;
  /** e.g. while a confirmed action is still running. */
  escapeDisabled?: boolean;
}

function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
  ).filter((el) => el.getClientRects().length > 0);
}

/**
 * Where focus goes back to when a dialog closes: its opener, or the opener's nearest
 * focusable ancestor when the opener got disabled meanwhile (e.g. a "Pause" button that
 * turns busy in the same render that closes the dialog), instead of dropping to <body>.
 */
function focusRestoreTarget(el: HTMLElement | null): HTMLElement | null {
  if (!el?.isConnected) return null;
  if (!el.matches(":disabled")) return el;
  return el.parentElement?.closest<HTMLElement>(FOCUSABLE_SELECTOR) ?? null;
}

/** Container refs of every modal that is currently open. */
const openModals = new Set<RefObject<HTMLElement | null>>();

/**
 * The open modal that paints on top. All overlays share one z-index, so the container that
 * comes last in document order (or is nested inside another one) is the visible one.
 */
function topmostModal(): HTMLElement | null {
  let top: HTMLElement | null = null;
  for (const ref of openModals) {
    const el = ref.current;
    if (!el || !el.isConnected) continue;
    if (
      top === null ||
      top.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING
    ) {
      top = el;
    }
  }
  return top;
}

/**
 * Modal keyboard/focus behaviour shared by dialogs and drawers:
 * - focuses `initialFocusRef` once per open (never again on later re-renders, so the
 *   1 s live snapshot stream cannot yank focus away from the button the user tabbed to),
 * - Escape calls the *latest* `onEscape` (read through a ref, so inline callbacks with a
 *   new identity on every render do not re-run the effect),
 * - Tab / Shift+Tab wrap inside the dialog,
 * - focus returns to the previously focused element when the dialog closes,
 * - with several modals open (e.g. a confirm dialog plus the audit drawer opened from the
 *   tray), only the topmost one handles keys, so they neither fight over Tab focus nor all
 *   close on a single Escape.
 */
export function useModalFocus({
  open,
  containerRef,
  initialFocusRef,
  onEscape,
  escapeDisabled = false,
}: ModalFocusOptions): void {
  const onEscapeRef = useRef(onEscape);
  const escapeDisabledRef = useRef(escapeDisabled);

  useLayoutEffect(() => {
    onEscapeRef.current = onEscape;
    escapeDisabledRef.current = escapeDisabled;
  });

  useEffect(() => {
    if (!open) return;

    openModals.add(containerRef);
    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    initialFocusRef.current?.focus();

    const handleKeyDown = (e: KeyboardEvent) => {
      const container = containerRef.current;
      if (!container || topmostModal() !== container) return;

      if (e.key === "Escape") {
        if (escapeDisabledRef.current) return;
        e.preventDefault();
        onEscapeRef.current();
        return;
      }
      if (e.key !== "Tab") return;

      const focusables = focusableElements(container);
      if (focusables.length === 0) {
        e.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      const outside = !(active instanceof Node) || !container.contains(active);
      if (e.shiftKey && (active === first || outside)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && (active === last || outside)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      openModals.delete(containerRef);
      focusRestoreTarget(previouslyFocused)?.focus();
    };
  }, [open, containerRef, initialFocusRef]);
}
