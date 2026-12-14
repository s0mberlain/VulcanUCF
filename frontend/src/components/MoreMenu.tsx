import { Fragment, useEffect, useRef, type KeyboardEvent as ReactKeyboardEvent, type ReactNode, type RefObject } from "react";
import { useLocation } from "react-router-dom";
import { t } from "../i18n";

const items = (d: HTMLDetailsElement) => Array.from(d.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)'));

/**
 * Shared behaviour of every action menu (a <details class="menu-btn"> with a role="menu" popup):
 * opening moves the focus to the first entry, arrow keys, Home and End move between entries,
 * Escape closes and returns the focus to the button, and a click outside, Tab away or a change of
 * page closes it. Returns the ref for the <details> and a keydown handler for it.
 */
export function useMenu(): {
  ref: RefObject<HTMLDetailsElement | null>;
  onKeyDown: (e: ReactKeyboardEvent) => void;
  close: () => void;
} {
  const ref = useRef<HTMLDetailsElement>(null);
  const { pathname } = useLocation();
  // closing after a pick hands the focus back to the button, so a dialog the pick opens returns there
  const close = () => {
    const d = ref.current;
    if (!d) return;
    d.open = false;
    d.querySelector("summary")?.focus();
  };
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const onToggle = () => {
      if (d.open) requestAnimationFrame(() => items(d)[0]?.focus());
    };
    const onDown = (e: MouseEvent) => {
      if (d.open && !d.contains(e.target as Node)) d.open = false;
    };
    const onFocusOut = (e: FocusEvent) => {
      if (d.open && e.relatedTarget instanceof Node && !d.contains(e.relatedTarget)) d.open = false;
    };
    d.addEventListener("toggle", onToggle);
    d.addEventListener("focusout", onFocusOut);
    document.addEventListener("mousedown", onDown);
    return () => {
      d.removeEventListener("toggle", onToggle);
      d.removeEventListener("focusout", onFocusOut);
      document.removeEventListener("mousedown", onDown);
    };
  }, []);
  // a new page never inherits an open menu
  useEffect(() => {
    if (ref.current) ref.current.open = false;
  }, [pathname]);
  const onKeyDown = (e: ReactKeyboardEvent) => {
    const d = ref.current;
    if (!d) return;
    if (e.key === "Escape" && d.open) {
      e.preventDefault();
      e.stopPropagation();
      d.open = false;
      d.querySelector("summary")?.focus();
      return;
    }
    if (!d.open) {
      if (e.key === "ArrowDown" && e.target === d.querySelector("summary")) {
        e.preventDefault();
        d.open = true;
      }
      return;
    }
    const list = items(d);
    if (!list.length) return;
    const at = list.indexOf(document.activeElement as HTMLButtonElement);
    const move = (i: number) => {
      e.preventDefault();
      list[(i + list.length) % list.length].focus();
    };
    if (e.key === "ArrowDown") move(at + 1);
    else if (e.key === "ArrowUp") move(at < 0 ? list.length - 1 : at - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(list.length - 1);
  };
  return { ref, onKeyDown, close };
}

export interface MoreItem {
  label: string;
  onClick: () => void;
  /** destructive: shown last, in the danger colour */
  danger?: boolean;
}

/** "More" menu for the rarer actions of a page or row; destructive ones come last. */
export function MoreMenu({
  items,
  label = t("More"),
  small = false,
}: {
  items: (MoreItem | false | null | undefined)[];
  label?: string;
  small?: boolean;
}) {
  const menu = useMenu();
  const shown = items.filter((x): x is MoreItem => !!x).sort((a, b) => Number(!!a.danger) - Number(!!b.danger));
  if (!shown.length) return null;
  return (
    <details className="menu-btn" ref={menu.ref} onKeyDown={menu.onKeyDown}>
      <summary className={"btn" + (small ? " btn-sm" : "")} aria-label={label} aria-haspopup="menu">
        {small ? <span aria-hidden="true">⋯</span> : label}
      </summary>
      <div className="menu-pop" role="menu">
        {shown.map((x, i) => (
          <Fragment key={x.label}>
            {/* destructive entries sit apart from the rest, behind a rule */}
            {x.danger && i > 0 && !shown[i - 1].danger && <div role="separator" className="menu-sep" />}
            <button
              type="button"
              role="menuitem"
              className={x.danger ? "menu-danger" : undefined}
              onClick={() => {
                menu.close();
                x.onClick();
              }}
            >
              {x.label}
            </button>
          </Fragment>
        ))}
      </div>
    </details>
  );
}

/**
 * The actions of a table row: one visible action (usually Edit, labelled with the row's name for
 * screen readers) and the rest, such as Delete, in a "⋯" menu.
 */
export function RowActions({
  name,
  onEdit,
  editLabel = t("Edit"),
  more = [],
  children,
}: {
  name: string;
  onEdit?: () => void;
  editLabel?: string;
  more?: (MoreItem | false | null | undefined)[];
  children?: ReactNode;
}) {
  return (
    <div className="row-actions">
      {children}
      {onEdit && (
        <button type="button" className="btn btn-sm" onClick={onEdit} aria-label={`${editLabel}: ${name}`}>
          {editLabel}
        </button>
      )}
      <MoreMenu items={more} small label={t("More actions for {name}", { name })} />
    </div>
  );
}
