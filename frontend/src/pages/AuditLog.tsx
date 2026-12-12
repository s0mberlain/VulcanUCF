import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type AuditEntry } from "../api";
import { t } from "../i18n";
import { fmtStamp } from "../lib/format";
import { PageHelp } from "../components/HelpTip";

/** "risk_level" → "Risk level": field and action names read as words, not schema names. */
function words(key: string): string {
  const s = key.replace(/_/g, " ").trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

const ACTION_LABEL: Record<string, string> = {
  create: t("Created"),
  update: t("Changed"),
  delete: t("Deleted"),
  login: t("Signed in"),
  status: t("Status changed"),
  verify: t("Check recorded"),
  import: t("Imported"),
  export: t("Exported"),
  upload: t("Uploaded"),
  comment: t("Commented"),
  password_change: t("Password changed"),
};

const ENTITY_LABEL: Record<string, string> = {
  l1: t("L1 use case"),
  l2: t("L2 use case"),
  l3: t("Rule"),
  user: t("User"),
  system: t("System"),
  interview: t("Interview"),
  campaign: t("Campaign"),
  test: t("Test"),
  task: t("Task"),
  settings: t("Settings"),
  log_source: t("Log source"),
  snapshot: t("Snapshot"),
  business_driver: t("Business driver"),
  compliance_driver: t("Compliance driver"),
  api_token: t("API token"),
};

/** The filter choices: the frequent actions; anything else still shows under "All changes". */
const ACTION_FILTERS = ["create", "update", "delete", "status", "verify"];

function value(v: unknown): string {
  if (v === null || v === undefined || v === "") return "–";
  if (Array.isArray(v)) return v.length ? v.map(value).join(", ") : "–";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function summarize(changes: Record<string, unknown>): string {
  return Object.entries(changes)
    .map(([k, v]) => {
      if (Array.isArray(v) && v.length === 2) return `${words(k)}: ${value(v[0])} → ${value(v[1])}`;
      return `${words(k)}: ${value(v)}`;
    })
    .join(" · ");
}

const LIMIT = 200;

export default function AuditLog() {
  const [entries, setEntries] = useState<AuditEntry[] | null>(null);
  const [users, setUsers] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  // the filters live in the address, so a filtered view can be shared or bookmarked
  const [params, setParams] = useSearchParams();
  const user = params.get("user") ?? "";
  const action = params.get("action") ?? "";
  // sign-ins outnumber changes many times over: hidden unless asked for
  const logins = params.get("logins") === "1";
  const setFilter = (key: string, value: string) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p);
        if (value) n.set(key, value);
        else n.delete(key);
        return n;
      },
      { replace: true },
    );
  const filtered = !!(user || action || logins);

  useEffect(() => {
    api
      .auditUsers()
      .then(setUsers)
      .catch(() => setUsers([]));
  }, []);
  useEffect(() => {
    setEntries(null);
    api
      .audit(LIMIT, {
        username: user,
        action: action === "login" ? "login" : action,
        hide_logins: !logins && action !== "login",
      })
      .then(setEntries)
      .catch((e: Error) => setError(e.message));
  }, [user, action, logins]);

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Audit log")}<PageHelp /></h1>
          <div className="subtitle">
            {t("Every change and sign-in, newest first (up to {n} entries per view).", { n: LIMIT })}
          </div>
        </div>
      </header>
      <div className="toolbar filter-bar">
        <label className="field-inline">
          {t("User")}
          <select className="input" value={user} onChange={(e) => setFilter("user", e.target.value)}>
            <option value="">{t("Everyone")}</option>
            {users.map((u) => (
              <option key={u} value={u}>
                {u}
              </option>
            ))}
          </select>
        </label>
        <label className="field-inline">
          {t("Action")}
          <select className="input" value={action} onChange={(e) => setFilter("action", e.target.value)}>
            <option value="">{t("All changes")}</option>
            {ACTION_FILTERS.map((a) => (
              <option key={a} value={a}>
                {ACTION_LABEL[a]}
              </option>
            ))}
            <option value="login">{ACTION_LABEL.login}</option>
          </select>
        </label>
        {/* stays in place when an action is chosen (it then has no effect), so the bar does not shift */}
        <label className="check" title={action ? t("Applies when all changes are shown") : undefined}>
          <input
            type="checkbox"
            checked={action === "login" || (!action && logins)}
            disabled={!!action}
            onChange={(e) => setFilter("logins", e.target.checked ? "1" : "")}
          />{" "}
          {t("Include sign-ins")}
        </label>
      </div>
      {error && <p className="form-error">{error}</p>}
      <section className="card table-card">
        <table className="table">
          <thead>
            <tr>
              <th>{t("When")}</th>
              <th>{t("User")}</th>
              <th>{t("Action")}</th>
              <th>{t("Object")}</th>
              <th>{t("Changes")}</th>
            </tr>
          </thead>
          <tbody>
            {entries?.map((e) => (
              <tr key={e.id}>
                <td style={{ whiteSpace: "nowrap" }}>{fmtStamp(e.at)}</td>
                <td>
                  {e.username}
                  {e.ip && <div className="small muted mono">{e.ip}</div>}
                </td>
                <td>{ACTION_LABEL[e.action] ?? words(e.action)}</td>
                <td>
                  <span className="muted">{ENTITY_LABEL[e.entity] ?? words(e.entity)}</span>{" "}
                  {e.entity === "l3" && e.entity_key && e.action !== "delete" ? (
                    <Link className="mono" to={`/usecases/l3/${encodeURIComponent(e.entity_key)}`}>
                      {e.entity_key}
                    </Link>
                  ) : (
                    <span className="mono">{e.entity_key}</span>
                  )}
                </td>
                <td className="changes">{summarize(e.changes)}</td>
              </tr>
            ))}
            {entries && !entries.length && (
              <tr className="row-empty">
                <td colSpan={5} className="muted">
                  {t("No entries match the filter.")}{" "}
                  {filtered && (
                    <button type="button" className="link-btn" onClick={() => setParams({}, { replace: true })}>
                      {t("Clear filters")}
                    </button>
                  )}
                </td>
              </tr>
            )}
            {!entries && !error && (
              <tr>
                <td colSpan={5} className="muted">
                  {t("Loading…")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>
    </>
  );
}
