import { NavLink } from "react-router-dom";
import { useAuth } from "../auth";
import { t } from "../i18n";

/**
 * Campaigns, quick tests and the test library are one menu entry (Verify › Campaigns); these
 * tabs move between them. The red team only has its campaigns, so it gets no tabs.
 */
export default function TestTabs() {
  const { user } = useAuth();
  if (user?.role === "red_team") return null;
  const tabs: [string, string][] = [
    ["/verification/campaigns", t("Campaigns")],
    ["/verification/quick-tests", t("Quick tests")],
    ["/verification/library", t("Test library")],
  ];
  return (
    <nav className="tabs" aria-label={t("Tests")}>
      {tabs.map(([to, label]) => (
        <NavLink key={to} to={to} end className={({ isActive }) => "tab tab-link" + (isActive ? " active" : "")}>
          {label}
        </NavLink>
      ))}
    </nav>
  );
}
