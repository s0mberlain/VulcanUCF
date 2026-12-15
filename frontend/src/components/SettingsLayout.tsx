import { Suspense } from "react";
import { Navigate, NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../auth";
import { t } from "../i18n";
import NavIcon from "./NavIcon";
import { SETTINGS_GROUPS, SETTINGS_SECTIONS, sectionRoles } from "../nav";

/**
 * The Settings hub: framework lists, data exchange, access and app settings in one place, with a
 * side navigation of the sections the user's role may open. Each section is its own route
 * (/settings/<key>), so links and bookmarks point at a section.
 */
export default function SettingsLayout() {
  const { can } = useAuth();
  const groups = SETTINGS_GROUPS.map((g) => ({ ...g, sections: g.sections.filter((s) => can(...sectionRoles(s))) })).filter(
    (g) => g.sections.length,
  );
  return (
    <div className="hub-layout">
      <nav className="hub-nav" aria-label={t("Settings")}>
        <span className="hub-nav-title">{t("Settings")}</span>
        {groups.map((g) => (
          <div key={g.label} className="hub-nav-group" role="group" aria-label={g.label}>
            <span className="hub-nav-head" aria-hidden="true">{g.label}</span>
            {g.sections.map((s) => (
              <NavLink key={s.key} to={`/settings/${s.key}`} className="hub-nav-link">
                <NavIcon name={s.icon} />
                <span className="nav-label">{s.label}</span>
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div className="hub-main stack-lg">
        <Suspense fallback={<p className="muted">{t("Loading…")}</p>}>
          <Outlet />
        </Suspense>
      </div>
    </div>
  );
}

/** /settings without a section: the section named in the old #anchor, else the first one allowed. */
export function SettingsIndex() {
  const { can } = useAuth();
  const { hash } = useLocation();
  const allowed = SETTINGS_SECTIONS.filter((s) => can(...sectionRoles(s)));
  const fromHash = allowed.find((s) => `#${s.key}` === hash);
  const first = fromHash ?? allowed[0];
  return <Navigate to={first ? `/settings/${first.key}` : "/"} replace />;
}
