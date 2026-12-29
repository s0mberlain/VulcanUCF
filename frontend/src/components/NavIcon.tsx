/** Navigation icons: one 24 px grid, 1.7 px round stroke, drawn for this menu. */
const PATHS: Record<string, string> = {
  dashboard: "M4 4h6v7H4zM14 4h6v4h-6zM14 12h6v8h-6zM4 15h6v5H4z",
  usecases: "M12 3l9 5-9 5-9-5 9-5zM3 13l9 5 9-5M3 17.5l9 5 9-5",
  requests: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  verification: "M12 21a9 9 0 100-18 9 9 0 000 18zM8 12.5l3 3 5-6",
  priorities: "M4 6h16M4 12h11M4 18h6",
  exceptions: "M6 3h12v18H6zM9.5 8h5M9.5 11.5h5M9 17l1.8 1.8L15 14.5",
  owners: "M12 11a4 4 0 100-8 4 4 0 000 8zM5 21c0-4 3-6.5 7-6.5s7 2.5 7 6.5M12 14.5V18",
  threat: "M12 3l8 3v6c0 4.6-3.2 7.8-8 9-4.8-1.2-8-4.4-8-9V6l8-3z",
  attack: "M12 8a4 4 0 100 8 4 4 0 000-8zM12 2v4M12 18v4M2 12h4M18 12h4",
  output: "M5 20V11M12 20V4M19 20v-7",
  history: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3.5 2",
  reports: "M6 3h9l4 4v14H6zM14 3v5h5M12 11v6M9 14l3 3 3-3",
  drivers: "M5 21V4M5 4h12l-2.5 4 2.5 4H5",
  stride: "M6 3v12M6 15a3 3 0 100 6 3 3 0 000-6zM18 9a3 3 0 100-6 3 3 0 000 6zM18 9c0 5-12 2-12 6",
  references: "M6 3h12v18H6zM9.5 8h5M9.5 12h5M9.5 16h3",
  transfer: "M7 20V5M7 5L4 8M7 5l3 3M17 4v15M17 19l-3-3M17 19l3-3",
  integrations: "M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0V8zM12 17v4",
  audit: "M11 4a7 7 0 100 14 7 7 0 000-14zM20 20l-4.2-4.2M8.5 11h5M11 8.5v5",
  users: "M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M17 4.5a3 3 0 010 6M18 14.3c2.3.5 3.5 2.4 3.5 5.7",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4h2V5zM9 15v4h2v-4z",
  campaigns: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 8a4 4 0 100 8 4 4 0 000-8zM12 11.5v1",
  quick: "M13 2L4 14h7l-1 8 9-12h-7l1-8z",
  gaps: "M12 4l9 16H3L12 4zM12 10v4M12 17h.01",
  library: "M4 5h16v4H4zM4 11h16v4H4zM4 17h16v3H4z",
  logsources: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6",
  rules: "M5 4h14v16H5zM9 9.5l2 2 4-4M9 16h6",
  tasks: "M9 6h11M9 12h11M9 18h11M3.5 6l1.5 1.5L7.5 5M3.5 12l1.5 1.5L7.5 11M3.5 18l1.5 1.5L7.5 17",
  signout: "M10 4H5v16h5M15 8l4 4-4 4M19 12H9",
  search: "M10.5 4a6.5 6.5 0 100 13 6.5 6.5 0 000-13zM20 20l-4.8-4.8",
  help: "M12 21a9 9 0 100-18 9 9 0 000 18zM9.6 9.3a2.5 2.5 0 014.8.9c0 1.7-2.4 2.3-2.4 3.6M12 17h.01",
  evidence: "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
  interval: "M4 6h16v14H4zM4 10h16M8 3v5M16 3v5M12 13v3l2 1",
  sso: "M15 4a5 5 0 100 10 5 5 0 000-10zM11.5 12.5L3 21M6.5 17.5l2.5 2.5M9 15l2 2M15.5 8.5h.01",
};

export type NavIconKey = keyof typeof PATHS;

export default function NavIcon({ name }: { name: NavIconKey }) {
  return (
    <svg className="nav-ico" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d={PATHS[name]} fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
