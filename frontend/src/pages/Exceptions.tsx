import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type ExceptionFilter, type ExceptionKind, type ExceptionRow } from "../api";
import { useAuth } from "../auth";
import EmptyState from "../components/EmptyState";
import { PageHelp } from "../components/HelpTip";
import { ErrorNote, ShowMore, useLoad, useShowMore } from "../components/ui";
import { t } from "../i18n";
import { exceptionHref, FILTERS, gapText, gapTitle, KIND_LABEL, KINDS, STATUS } from "../lib/exceptions";
import { fmtDate } from "../lib/format";

/** The status, and under it what an entry still needs or how long it runs. */
function StatusCell({ x }: { x: ExceptionRow }) {
  const s = STATUS[x.status];
  return (
    <div className="stack-xs">
      <span>
        <span className={s.cls}>{s.label}</span>
      </span>
      {x.request_status && x.status !== x.request_status && x.status !== "needs_review" && (
        <span className="small muted">{t("Renewal: {state}", { state: STATUS[x.request_status].label })}</span>
      )}
      {x.status === "in_force" && x.days_left !== null && x.days_left <= 30 && (
        <span className="small text-err">{x.days_left ? t("Ends in {n} days", { n: x.days_left }) : t("Ends today")}</span>
      )}
      {x.gone && !["closed", "revoked", "withdrawn"].includes(x.status) && <span className="small muted">{t("What it is about was deleted")}</span>}
    </div>
  );
}

/** Plan › Exceptions: every gap accepted for a limited time, with who carries and approved it. */
export default function Exceptions() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const [params, setParams] = useSearchParams();
  const filter = FILTERS.find((f) => f.key === params.get("f"))?.key ?? null;
  const kind = KINDS.find((k) => k === params.get("kind")) ?? "";
  const [q, setQ] = useState("");
  const load = useLoad(() => api.exceptions());
  const all = useMemo(() => load.data ?? [], [load.data]);
  const set = (key: string, v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set(key, v);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  const needle = q.trim().toLowerCase();
  const rows = useMemo(
    () =>
      all.filter(
        (x) =>
          (!filter || x.filters.includes(filter)) &&
          (!kind || x.kind === kind) &&
          (!needle ||
            [x.code, x.subject_code, gapTitle(x.kind, x.subject_title), x.owner].join(" ").toLowerCase().includes(needle)),
      ),
    [all, filter, kind, needle],
  );
  const page = useShowMore(rows, 50);
  const chip = (key: ExceptionFilter | null, label: string, n: number) => (
    <button
      key={label}
      type="button"
      className={"filter-chip tap" + (filter === key ? " active" : "")}
      aria-pressed={filter === key}
      onClick={() => set("f", key)}
    >
      {label} <span className="chip-count">{load.data ? n : "…"}</span>
    </button>
  );
  const create = (
    <Link className="btn btn-primary" to="/exceptions/new">
      {t("New exception")}
    </Link>
  );

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Exceptions")}<PageHelp /></h1>
          <div className="subtitle">
            {t("Detection gaps that are accepted for a limited time: who carries the risk, who approved it and until when.")}
          </div>
        </div>
        <div className="row-actions">
          <Link className="btn" to="/reports#exceptions">
            {t("Export for a period")}
          </Link>
          {editor && create}
        </div>
      </header>
      <ErrorNote error={load.error} onRetry={() => void load.reload()} />
      {load.data && !all.length ? (
        <EmptyState title={t("No exceptions yet")} action={editor && create}>
          {t("An exception accepts a detection gap until a date: with a reason, a risk owner and the approval of a second person. Ask for one with Accept risk next to a gap, for example on a finding or a rule below its target.")}
        </EmptyState>
      ) : (
        <>
          <div className="toolbar stack-sm">
            <div role="group" aria-label={t("Show")} className="chips">
              {chip(null, t("All"), all.length)}
              {FILTERS.map((f) => chip(f.key, f.label, all.filter((x) => x.filters.includes(f.key)).length))}
            </div>
            <div className="filter-bar">
              <select
                className="input tap"
                aria-label={t("Kind of gap")}
                style={{ width: "auto" }}
                value={kind}
                onChange={(e) => set("kind", e.target.value as ExceptionKind | "")}
              >
                <option value="">{t("All kinds of gap")}</option>
                {KINDS.map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABEL[k]}
                  </option>
                ))}
              </select>
              <input
                className="input filter-search tap"
                type="search"
                aria-label={t("Search by number, gap or risk owner")}
                placeholder={t("Number, gap or risk owner")}
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </div>
          </div>
          <div className="card table-card" aria-busy={!load.data && !load.error}>
            <table className="table table-stack">
              <thead>
                <tr>
                  <th style={{ width: 90 }}>{t("No.")}</th>
                  <th>{t("Detection gap")}</th>
                  <th className="num">{t("Residual risk")}</th>
                  <th>{t("Risk owner")}</th>
                  <th>{t("Approved by")}</th>
                  <th>{t("Until")}</th>
                  <th>{t("Status")}</th>
                </tr>
              </thead>
              <tbody>
                {page.shown.map((x) => (
                  <tr key={x.number}>
                    <td className="mono nowrap ex-no">{x.code}</td>
                    <td>
                      <Link to={exceptionHref(x.number)} className="rule-link">
                        <span className="small muted">
                          {KIND_LABEL[x.kind]}
                          {x.subject_code && <> · <span className="mono">{x.subject_code}</span></>}
                        </span>
                        <span className="strong-500">{gapTitle(x.kind, x.subject_title)}</span>
                      </Link>
                      <div className="small muted">{gapText(x.kind, x.gap)}</div>
                    </td>
                    <td className="num" data-label={t("Residual risk")}>
                      {x.residual_risk ? <span className={`risk risk-${x.residual_risk}`}>{x.residual_risk}</span> : <span className="muted">–</span>}
                    </td>
                    <td data-label={t("Risk owner")}>{x.owner || <span className="muted">–</span>}</td>
                    <td data-label={t("Approved by")}>{x.approved_by ?? <span className="muted">–</span>}</td>
                    <td className="date nowrap" data-label={t("Until")}>{fmtDate(x.end_date)}</td>
                    <td data-label={t("Status")}>
                      <StatusCell x={x} />
                    </td>
                  </tr>
                ))}
                {load.data && !rows.length && (
                  <tr className="row-empty">
                    <td colSpan={7} className="muted">
                      {t("Nothing matches the filter.")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            {!load.data && !load.error && <p className="muted" style={{ padding: 16 }}>{t("Loading…")}</p>}
            <ShowMore {...page} />
          </div>
        </>
      )}
    </>
  );
}
