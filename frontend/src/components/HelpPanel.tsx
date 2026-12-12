import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { api, type BuildInfo } from "../api";
import { helpHref, helpSectionFor } from "../help";
import { getLang, t } from "../i18n";
import type { Guide } from "../lib/guide";

/*
 * The help panel: "?" next to a title, the ? key and "Learn more" in an ⓘ open the guide section
 * beside the page, so the work stays in view. The Help page keeps the whole guide.
 */

interface HelpPanelApi {
  /** Open the guide at this section; without a section, the Help page. */
  openHelp: (anchor: string) => void;
}

const Ctx = createContext<HelpPanelApi | null>(null);

export function useHelpPanel(): HelpPanelApi | null {
  return useContext(Ctx);
}

type GuideModule = typeof import("../lib/guide");

export function HelpPanelProvider({ children }: { children: ReactNode }) {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  // the sections opened in this panel, last one shown; links inside it add to the list
  const [trail, setTrail] = useState<string[]>([]);
  const opener = useRef<HTMLElement | null>(null);

  const openHelp = useCallback(
    (anchor: string) => {
      if (!anchor || window.location.pathname === "/help") {
        setTrail([]);
        navigate(helpHref(anchor));
        return;
      }
      if (!trail.length) opener.current = document.activeElement as HTMLElement | null;
      setTrail([anchor]);
    },
    [navigate, trail.length],
  );
  const close = useCallback(() => {
    setTrail([]);
    // back to where the reader was, if that is still on the page
    const el = opener.current;
    opener.current = null;
    if (el?.isConnected) el.focus();
  }, []);

  // "?" opens the section about the current screen (not while typing, not over a dialog)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "?" || e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented) return;
      const el = e.target as HTMLElement | null;
      if (el?.closest("input, textarea, select, [contenteditable=''], [contenteditable='true'], dialog[open]")) return;
      e.preventDefault();
      openHelp(helpSectionFor(window.location.pathname));
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [openHelp]);

  // the Help page shows the whole guide, the panel is not needed there
  useEffect(() => {
    if (pathname === "/help") setTrail([]);
  }, [pathname]);

  const value = useMemo(() => ({ openHelp }), [openHelp]);
  return (
    <Ctx.Provider value={value}>
      {children}
      {trail.length > 0 && (
        <HelpPanel
          anchor={trail[trail.length - 1]}
          canGoBack={trail.length > 1}
          onBack={() => setTrail((s) => s.slice(0, -1))}
          onOpen={(a) => setTrail((s) => [...s, a])}
          onClose={close}
        />
      )}
    </Ctx.Provider>
  );
}

let guideModule: Promise<GuideModule> | null = null;
let buildInfo: Promise<BuildInfo | null> | null = null;

function HelpPanel({
  anchor,
  canGoBack,
  onBack,
  onOpen,
  onClose,
}: {
  anchor: string;
  canGoBack: boolean;
  onBack: () => void;
  onOpen: (anchor: string) => void;
  onClose: () => void;
}) {
  const titleId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const body = useRef<HTMLDivElement>(null);
  const [state, setState] = useState<{ mod: GuideModule; guide: Guide } | "loading" | "failed">("loading");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let live = true;
    setState("loading");
    guideModule ??= import("../lib/guide");
    buildInfo ??= api.buildInfo().catch(() => null);
    Promise.all([guideModule, buildInfo]).then(
      ([mod, build]) => live && setState({ mod, guide: mod.renderGuide(build) }),
      () => {
        guideModule = null;
        if (live) setState("failed");
      },
    );
    return () => {
      live = false;
    };
  }, [attempt]);

  const section = typeof state === "object" ? state.mod.guideSection(state.guide, anchor) : null;

  // a new section starts at its top, with the focus on its title
  useEffect(() => {
    body.current?.scrollTo(0, 0);
    heading.current?.focus();
  }, [anchor, state]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      if ((e.target as HTMLElement | null)?.closest("dialog[open]")) return;
      e.preventDefault();
      onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  // links to other sections open them here; links to files and websites open a new tab
  const onClick = (e: MouseEvent) => {
    const a = (e.target as HTMLElement).closest("a");
    const href = a?.getAttribute("href");
    if (href?.startsWith("#") && !e.metaKey && !e.ctrlKey) {
      e.preventDefault();
      onOpen(decodeURIComponent(href.slice(1)));
    }
  };

  const title =
    section?.title ?? (state === "loading" ? t("Help") : state === "failed" ? t("Help could not be loaded") : t("Help"));

  return (
    <aside className="help-panel" role="dialog" aria-modal="false" aria-labelledby={titleId}>
      <div className="help-panel-head">
        {canGoBack && (
          <button type="button" className="btn btn-ghost btn-sm help-panel-back" onClick={onBack}>
            ← {t("Back")}
          </button>
        )}
        <h2 id={titleId} ref={heading} tabIndex={-1}>
          {title}
        </h2>
        <button type="button" className="help-panel-close" onClick={onClose} aria-label={t("Close help")} title={t("Close (Esc)")}>
          <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
            <path d="M6 6l12 12M18 6L6 18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
          </svg>
        </button>
      </div>
      <div className="help-panel-body" ref={body}>
        {getLang() !== "en" && section && (
          <p className="help-note">{t("The guide's text is in English for now. Its contents, headings and the short explanations (i) are translated.")}</p>
        )}
        {state === "loading" && <p className="muted" role="status">{t("Loading…")}</p>}
        {state === "failed" && (
          <div className="form-error-box" role="alert">
            <span>{t("No connection to the server. Check the network and try again.")}</span>
            <button type="button" className="btn btn-sm" onClick={() => setAttempt((n) => n + 1)}>
              {t("Try again")}
            </button>
          </div>
        )}
        {typeof state === "object" && !section && (
          <p className="muted">{t("The guide has no section for this yet. The full guide has everything.")}</p>
        )}
        {section && <article className="help-article" onClick={onClick} dangerouslySetInnerHTML={{ __html: section.html }} />}
      </div>
      <div className="help-panel-foot">
        <Link className="btn btn-sm" to={helpHref(anchor)} onClick={() => onClose()}>
          {t("Open full guide")}
        </Link>
        <span className="muted small">{t("Press Esc to close")}</span>
      </div>
    </aside>
  );
}

/** Opens a guide section in the panel; falls back to the Help page outside the app frame. */
export function HelpLink({
  anchor,
  className,
  children,
  onOpen,
  ...rest
}: {
  anchor: string;
  className?: string;
  children: ReactNode;
  onOpen?: () => void;
  title?: string;
  "aria-label"?: string;
}) {
  const panel = useHelpPanel();
  return (
    <Link
      className={className}
      to={helpHref(anchor)}
      onClick={(e) => {
        onOpen?.();
        if (!panel || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
        e.preventDefault();
        panel.openHelp(anchor);
      }}
      {...rest}
    >
      {children}
    </Link>
  );
}
