import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Link, useLocation } from "react-router-dom";
import { GLOSSARY, helpHref, helpSectionFor, type HelpKey } from "../help";
import { t } from "../i18n";

// Only one explanation is open at a time: opening one closes the other.
let closeOpen: (() => void) | null = null;

/**
 * The ⓘ next to a score, rating or term (#126): a short explanation with its formula and a link
 * to the guide section. Opens on hover, keyboard focus or tap; Escape, a click elsewhere or
 * scrolling close it.
 */
export function HelpTip({ k, label }: { k: HelpKey; label?: string }) {
  const g = GLOSSARY[k];
  const formula = "formula" in g ? g.formula : undefined;
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const pop = useRef<HTMLDivElement>(null);
  const timer = useRef<number>();
  const id = useId();
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);

  const show = () => {
    window.clearTimeout(timer.current);
    if (closeOpen && closeOpen !== hide) closeOpen();
    closeOpen = hide;
    setOpen(true);
  };
  function hide() {
    window.clearTimeout(timer.current);
    if (closeOpen === hide) closeOpen = null;
    setOpen(false);
    setPos(null);
  }
  const later = (fn: () => void, ms: number) => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(fn, ms);
  };

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      const n = e.target as Node;
      if (!pop.current?.contains(n) && !btn.current?.contains(n)) hide();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        hide();
        btn.current?.focus();
      }
    };
    const onScroll = (e: Event) => {
      if (!pop.current?.contains(e.target as Node)) hide();
    };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey, true);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", hide);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey, true);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", hide);
    };
  }, [open]);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  // below the ⓘ, centred, kept inside the window; above it when there is no room below
  useLayoutEffect(() => {
    if (!open || !btn.current || !pop.current) return;
    const r = btn.current.getBoundingClientRect();
    const w = pop.current.offsetWidth;
    const h = pop.current.offsetHeight;
    const left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), window.innerWidth - w - 8);
    let top = r.bottom + 8;
    if (top + h > window.innerHeight - 8 && r.top - h - 8 > 8) top = r.top - h - 8;
    setPos({ left, top });
  }, [open]);

  return (
    <>
      <button
        ref={btn}
        type="button"
        className="help-i"
        aria-label={label ?? t("What is {term}?", { term: g.term })}
        aria-expanded={open}
        aria-describedby={open ? id : undefined}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          if (open) hide();
          else show();
        }}
        onPointerEnter={(e) => e.pointerType === "mouse" && later(show, 250)}
        onPointerLeave={(e) => e.pointerType === "mouse" && later(hide, 200)}
        onFocus={(e) => e.currentTarget.matches(":focus-visible") && show()}
      >
        i
      </button>
      {open &&
        createPortal(
          <div
            ref={pop}
            id={id}
            role="tooltip"
            className="help-pop"
            style={pos ? { left: pos.left, top: pos.top } : { visibility: "hidden", left: 0, top: 0 }}
            onPointerEnter={() => window.clearTimeout(timer.current)}
            onPointerLeave={(e) => e.pointerType === "mouse" && later(hide, 200)}
            onClick={(e) => e.stopPropagation()}
          >
            <strong className="help-pop-term">{g.term}</strong>
            <p>{g.text}</p>
            {formula && <code className="help-formula">{formula}</code>}
            <Link className="help-more" to={helpHref(g.anchor)} onClick={hide}>
              {t("Learn more in the guide")} →
            </Link>
          </div>,
          document.body,
        )}
    </>
  );
}

/** A label with its ⓘ, kept together on one line. */
export function WithHelp({ k, children }: { k: HelpKey; children: ReactNode }) {
  return (
    <span className="help-lbl">
      {children}
      <HelpTip k={k} />
    </span>
  );
}

/** The "?" next to a page title: opens the guide section that explains this screen. */
export function PageHelp() {
  const { pathname } = useLocation();
  return (
    <Link
      className="page-help"
      to={helpHref(helpSectionFor(pathname))}
      title={t("Help for this page (?)")}
      aria-label={t("Help for this page")}
    >
      ?
    </Link>
  );
}
