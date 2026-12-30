import { t } from "./i18n";
import type { Role } from "./api";
import type { NavIconKey } from "./components/NavIcon";

export interface NavItem {
  label: string;
  path: string;
  /** Only these roles see the entry (default: everyone except the red team). */
  roles?: Role[];
  /** Heading the entry is listed under in the sidebar: the stages of the use case cycle. */
  group: "start" | "plan" | "build" | "verify" | "measure";
  icon: NavIconKey;
  /** other path prefixes whose screens belong to this entry (an interview belongs to its system) */
  also?: string[];
}

/** Groups in menu order; "start" has no heading. */
export const NAV_GROUPS: { key: NavItem["group"]; label: string | null }[] = [
  { key: "start", label: null },
  { key: "plan", label: t("Plan") },
  { key: "build", label: t("Build") },
  { key: "verify", label: t("Verify") },
  { key: "measure", label: t("Measure") },
];

export const NAV_ITEMS: NavItem[] = [
  { label: t("Home"), path: "/", icon: "dashboard", group: "start" },
  { label: t("My work"), path: "/my-work", icon: "tasks", also: ["/tasks"], group: "start" },
  { label: t("Threat modelling"), path: "/systems", icon: "threat", also: ["/interviews"], group: "plan" },
  { label: t("Priorities"), path: "/priorities", icon: "priorities", group: "plan" },
  { label: t("Exceptions"), path: "/exceptions", icon: "exceptions", group: "plan" },
  { label: t("ATT&CK coverage"), path: "/attack", icon: "attack", group: "plan" },
  { label: t("Use cases"), path: "/usecases", icon: "usecases", group: "build" },
  { label: t("Detection requests"), path: "/requests", icon: "requests", group: "build" },
  { label: t("Log sources"), path: "/log-sources", icon: "logsources", group: "build" },
  { label: t("Due checks"), path: "/verification/due", icon: "rules", group: "verify" },
  {
    label: t("Campaigns"),
    path: "/verification/campaigns",
    icon: "campaigns",
    group: "verify",
    also: ["/verification/tests", "/verification/quick-tests", "/verification/library"],
    roles: ["admin", "analyst", "auditor", "red_team"],
  },
  { label: t("Findings"), path: "/verification/findings", icon: "gaps", group: "verify" },
  { label: t("Output metrics"), path: "/output", icon: "output", group: "measure" },
  { label: t("History & trends"), path: "/history", icon: "history", group: "measure" },
  { label: t("Reports & exports"), path: "/reports", icon: "reports", group: "measure" },
];

/** The single entry at the foot of the menu; its sections are listed in SETTINGS_SECTIONS. */
export const SETTINGS_ITEM: NavItem = {
  label: t("Settings"),
  path: "/settings",
  icon: "settings",
  group: "start",
  roles: ["admin", "analyst", "auditor"],
};

/** Help and the user guide, at the foot of the menu for every role (#126). */
export const HELP_ITEM: NavItem = {
  label: t("Help"),
  path: "/help",
  icon: "help",
  group: "start",
  roles: ["admin", "analyst", "auditor", "red_team"],
};

export interface SettingsSection {
  key: string;
  label: string;
  icon: NavIconKey;
  /** Only these roles see (and may open) the section; default: admin, analyst, auditor. */
  roles?: Role[];
}

/** Sections of the Settings hub, grouped as in its side navigation (route: /settings/<key>). */
export const SETTINGS_GROUPS: { label: string; sections: SettingsSection[] }[] = [
  {
    label: t("General"),
    sections: [
      { key: "general", icon: "rules", label: t("SIEM name of rules"), roles: ["admin"] },
      { key: "attack", icon: "attack", label: t("MITRE ATT&CK data"), roles: ["admin"] },
      { key: "verification", icon: "interval", label: t("Verification intervals"), roles: ["admin"] },
      { key: "evidence", icon: "evidence", label: t("Evidence storage"), roles: ["admin"] },
    ],
  },
  {
    label: t("Framework"),
    sections: [
      { key: "drivers", icon: "drivers", label: t("Business drivers") },
      { key: "risk-owners", icon: "owners", label: t("Risk owners") },
      { key: "stride", icon: "stride", label: t("STRIDE mapping") },
      { key: "references", icon: "references", label: t("Reference lists") },
    ],
  },
  {
    label: t("Data exchange"),
    sections: [
      { key: "data", icon: "transfer", label: t("Import / Export") },
      { key: "integrations", icon: "integrations", label: t("Integrations") },
    ],
  },
  {
    label: t("Access"),
    sections: [
      { key: "users", icon: "users", label: t("Users"), roles: ["admin"] },
      { key: "sso", icon: "sso", label: t("Single sign-on"), roles: ["admin"] },
      { key: "audit", icon: "audit", label: t("Audit log"), roles: ["admin", "auditor"] },
    ],
  },
];

export const SETTINGS_SECTIONS: SettingsSection[] = SETTINGS_GROUPS.flatMap((g) => g.sections);

export const sectionRoles = (s: SettingsSection): Role[] => s.roles ?? ["admin", "analyst", "auditor"];
