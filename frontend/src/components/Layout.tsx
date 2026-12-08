import { Suspense, useEffect, useRef, useState } from "react";
import { Link, Outlet, useLocation } from "react-router-dom";
import { api, changeCount, type Role } from "../api";
import { ROLE_LABEL, useAuth } from "../auth";
import { isOverdue } from "../lib/verification";
import { NAV_GROUPS, NAV_ITEMS, SETTINGS_ITEM, SETTINGS_SECTIONS, type NavItem } from "../nav";
import LanguageSelect from "./LanguageSelect";
import Logo from "./Logo";
import NavIcon from "./NavIcon";
import { t } from "../i18n";

function initials(name: string): string {
  return (
    name
      .split(/[\s._-]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((p) => p[0]!.toUpperCase())
      .join("") || "?"
  );
}

const COLLAPSE_KEY = "magma.sidebar.collapsed";

/** Does the current address belong to this entry? An interview belongs to its system. */
function belongs(item: NavItem, path: string): boolean {
  if (item.path === "/") return path === "/";
  return [item.path, ...(item.also ?? [])].some((p) => path === p || path.startsWith(p + "/"));
}

const COUNTS_MAX_AGE = 5 * 60 * 1000;

export default function Layout() {
  const { user, logout, can } = useAuth();
  const name = user?.display_name || user?.username || "";
  // On a phone the menu is folded away behind a button and closes again after a choice.
  const [open, setOpen] = useState(false);
  // On a wide screen the sidebar can be folded to an icon rail; the choice is remembered.
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const toggleCollapsed = () =>
    setCollapsed((x) => {
      try {
        localStorage.setItem(COLLAPSE_KEY, x ? "0" : "1");
      } catch {
        /* storage blocked: keep the choice for this visit only */
      }
      return !x;
    });
  const location = useLocation();
  const path = location.pathname;
  useEffect(() => setOpen(false), [path]);
  // one title per screen, so browser tabs and history entries can be told apart
  useEffect(() => {
    const hit = NAV_ITEMS.filter((n) => belongs(n, path)).sort((x, y) => y.path.length - x.path.length)[0];
    const section = SETTINGS_SECTIONS.find((x) => path === `/settings/${x.key}` || path.startsWith(`/settings/${x.key}/`));
    const label = section ? section.label : hit ? hit.label : path.startsWith("/account") ? t("Account") : path.startsWith("/settings") ? t("Settings") : "";
    document.title = label ? `${label} · ${t("Vulcan UCF")}` : t("Vulcan UCF");
  }, [path]);
  // red team accounts see only the entries that name their role; everyone else the rest
  const allowed = (item: { roles?: Role[] }) =>
    user?.role === "red_team" ? !!item.roles?.includes("red_team") : !item.roles || can(...item.roles);
  const visible = NAV_ITEMS.filter(allowed);
  // open work shown next to the entries that lead to it
  const [counts, setCounts] = useState({ requests: 0, overdue: 0, tasks: 0 });
  // reloaded after a change was saved, or when they are older than five minutes
  const countsFrom = useRef<{ user: string; changes: number; at: number } | null>(null);
  useEffect(() => {
    if (!user || user.role === "red_team") return;
    const last = countsFrom.current;
    if (last && last.user === user.username && last.changes === changeCount() && Date.now() - last.at < COUNTS_MAX_AGE) return;
    const from = { user: user.username, changes: changeCount(), at: Date.now() };
    countsFrom.current = from;
    Promise.all([api.detectionRequests(), api.due(30), api.tasks({ assignee: user.username })])
      .then(([r, d, tk]) => {
        if (countsFrom.current !== from) return; // a newer load is on its way
        setCounts({
          requests: r.requests.filter((x) => !x.archived && (x.status === "open" || x.status === "in_progress")).length,
          overdue: d.filter(isOverdue).length,
          tasks: tk.length,
        });
      })
      .catch(() => {
        if (countsFrom.current === from) countsFrom.current = null; // try again on the next page
      });
  }, [user?.username, path]);
  const countOf = (item: NavItem): { n: number; text: string } | null => {
    const n =
      item.path === "/requests"
        ? counts.requests
        : item.path === "/verification/due"
          ? counts.overdue
          : item.path === "/tasks"
            ? counts.tasks
            : 0;
    if (!n) return null;
    const text =
      item.path === "/verification/due"
        ? t("{n} overdue", { n })
        : item.path === "/tasks"
          ? t("{n} assigned to you", { n })
          : t("{n} open", { n });
    return { n, text };
  };
  // the current entry stays in view when the menu is taller than the window
  const navRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    navRef.current?.querySelector<HTMLElement>(".nav-link.active")?.scrollIntoView({ block: "nearest" });
  }, [path]);

  const link = (item: NavItem, active: boolean) => {
    const c = countOf(item);
    return (
      <Link
        key={item.path}
        to={item.path}
        className={"nav-link" + (active ? " active" : "")}
        aria-current={active ? "page" : undefined}
        title={item.label}
      >
        <NavIcon name={item.icon} />
        <span className="nav-label">{item.label}</span>
        {c && (
          <>
            <span className="nav-count" aria-hidden="true">
              {c.n}
            </span>
            <span className="sr-only">{c.text}</span>
          </>
        )}
      </Link>
    );
  };

  // the longest matching path wins, so /verification/campaigns/1 is not also "/verification/..."
  const current = [...visible, SETTINGS_ITEM].filter((n) => belongs(n, path)).sort((x, y) => y.path.length - x.path.length)[0];

  const group = (g: (typeof NAV_GROUPS)[number]) => {
    const items = visible.filter((item) => item.group === g.key);
    if (!items.length) return null;
    return (
      <div key={g.key} className="nav-group" role="group" aria-label={g.label ?? t("Start")}>
        {g.label && <span className="nav-group-head">{g.label}</span>}
        {items.map((item) => link(item, item === current))}
      </div>
    );
  };

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        {t("Skip to content")}
      </a>
      <nav
        className={"sidebar" + (open ? " is-open" : "") + (collapsed ? " is-collapsed" : "")}
        aria-label={t("Main")}
      >
        <div className="brand">
          <Logo />
          <span className="brand-name">{t("Vulcan UCF")}</span>
          <button
            type="button"
            className="nav-collapse"
            aria-expanded={!collapsed}
            aria-controls="nav-menu"
            title={collapsed ? t("Show menu") : t("Hide menu")}
            aria-label={collapsed ? t("Show menu") : t("Hide menu")}
            onClick={toggleCollapsed}
          >
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
              <path
                d={collapsed ? "M6 3l5 5-5 5" : "M10 3L5 8l5 5"}
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </button>
          <button
            type="button"
            className="nav-toggle"
            aria-expanded={open}
            aria-controls="nav-menu"
            onClick={() => setOpen((x) => !x)}
          >
            {open ? t("Close menu") : t("Menu")}
          </button>
        </div>
        <div id="nav-menu" className="nav-menu">
          <div className="nav-scroll" ref={navRef}>
            {NAV_GROUPS.map(group)}
          </div>
          <div className="nav-foot">
            {allowed(SETTINGS_ITEM) && <div className="nav-group">{link(SETTINGS_ITEM, SETTINGS_ITEM === current)}</div>}
            {user && (
              <div className="user-box">
                <Link
                  className={"avatar" + (path.startsWith("/account") ? " is-current" : "")}
                  to="/account"
                  title={t("Account and two-factor login")}
                  aria-label={t("Account and two-factor login")}
                  tabIndex={collapsed ? 0 : -1}
                >
                  {initials(name)}
                </Link>
                <Link
                  className={"user-meta" + (path.startsWith("/account") ? " is-current" : "")}
                  to="/account"
                  title={t("Account and two-factor login")}
                  aria-current={path.startsWith("/account") ? "page" : undefined}
                >
                  <span>{name}</span>
                  <span>
                    {ROLE_LABEL[user.role]} · {user.auth_source === "sso" ? "SSO" : t("Local")}
                  </span>
                </Link>
                <LanguageSelect save className="lang-dark" />
                <button type="button" className="signout" title={t("Sign out")} onClick={() => void logout()}>
                  <NavIcon name="signout" />
                  <span className="nav-label">{t("Sign out")}</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </nav>
      <main id="main" tabIndex={-1} className="content">
        <Suspense fallback={<p className="muted">{t("Loading…")}</p>}>
          <Outlet />
        </Suspense>
      </main>
    </div>
  );
}
