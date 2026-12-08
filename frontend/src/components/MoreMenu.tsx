import { useRef, type ReactNode } from "react";
import { t } from "../i18n";

export interface MoreItem {
  label: string;
  onClick: () => void;
  /** destructive: shown last, in the danger colour */
  danger?: boolean;
}

/** "More" menu for the rarer actions of a page or row; destructive ones come last. */
export function MoreMenu({ items, label = t("More"), small = false }: { items: (MoreItem | false | null | undefined)[]; label?: string; small?: boolean }) {
  const menu = useRef<HTMLDetailsElement>(null);
  const shown = items.filter((x): x is MoreItem => !!x).sort((a, b) => Number(!!a.danger) - Number(!!b.danger));
  if (!shown.length) return null;
  return (
    <details className="menu-btn" ref={menu}>
      <summary className={"btn" + (small ? " btn-sm" : "")} aria-label={label}>
        {small ? <span aria-hidden="true">⋯</span> : label}
      </summary>
      <div className="menu-pop" role="menu">
        {shown.map((x) => (
          <button
            key={x.label}
            type="button"
            role="menuitem"
            className={x.danger ? "menu-danger" : undefined}
            onClick={() => {
              if (menu.current) menu.current.open = false;
              x.onClick();
            }}
          >
            {x.label}
          </button>
        ))}
      </div>
    </details>
  );
}

/**
 * The actions of a table row: one visible action (usually Edit, labelled with the row's name for
 * screen readers) and the rest, such as Delete, in a "⋯" menu.
 */
export function RowActions({ name, onEdit, editLabel = t("Edit"), more = [], children }: {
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
