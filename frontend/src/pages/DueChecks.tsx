import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type DueRule } from "../api";
import { useAuth } from "../auth";
import { ErrorNote, ShowMore, useLoad, useShowMore } from "../components/ui";
import { BulkVerifyRules } from "../components/BulkEdit";
import { fmtDate, STATUS_LABEL } from "../lib/format";
import { matchesDue, urgency, type DueFilter } from "../lib/verification";
import { DueBadge } from "./Dashboard";
import { VerifyDialog } from "./UseCases";
import { LogSourceList } from "./LogSources";
import { t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

/** The window chips of both tabs: what counts as "due soon". */
export const WINDOWS = [
  { days: 30, label: t("Next 30 days") },
  { days: 90, label: t("Next 90 days") },
];

type Tab = "rules" | "log-sources";

/**
 * Due checks: rules and log sources that must be checked again (Verify group of the menu).
 * ?tab=log-sources opens the second tab; ?f=late|failed|overdue|never|soon preselects a filter.
 */
export default function DueChecks() {
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get("tab") === "log-sources" ? "log-sources" : "rules";
  const tabs: [Tab, string][] = [
    ["rules", t("Rules")],
    ["log-sources", t("Log sources")],
  ];
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Due checks")}<PageHelp /></h1>
          <div className="subtitle">
            {t("Rules and log sources are checked again at regular intervals: does the rule still detect, does the log source still deliver?")}
          </div>
        </div>
      </header>
      <div role="tablist" aria-label={t("What to check")} className="tabs">
        {tabs.map(([k, label]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={"tab" + (tab === k ? " active" : "")}
            onClick={() => setParams(k === "rules" ? {} : { tab: k }, { replace: true })}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === "rules" ? <RuleChecks key="rules" /> : <LogSourceList key="ls" mode="checks" />}
    </>
  );
}

const FILTERS: DueFilter[] = ["late", "failed", "overdue", "never", "soon"];

/** Rules to check: operational and maintenance rules by due date (was the Rule verification page). */
function RuleChecks() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const [params] = useSearchParams();
  const [days, setDays] = useState(30);
  const [filter, setFilter] = useState<DueFilter>(() => {
    const f = params.get("f") as DueFilter | null;
    return f && FILTERS.includes(f) ? f : "all";
  });
  const [q, setQ] = useState("");
  const [verifying, setVerifying] = useState<string | null>(null);
  // rules picked for one shared check ("Record check for selected")
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState(false);
  const due = useLoad<DueRule[]>(() => api.due(days), [days]);
  const scores = useLoad(() => api.scores());
  const k = scores.data?.kpis;
  const rows = useMemo(() => due.data ?? [], [due.data]);
  const needle = q.trim().toLowerCase();
  const shownRows = useMemo(
    () =>
      rows
        .filter((d) => matchesDue(d, filter) && (!needle || d.code.toLowerCase().includes(needle) || d.name.toLowerCase().includes(needle)))
        .sort((a, b) => urgency(a) - urgency(b)),
    [rows, filter, needle],
  );
  const page = useShowMore(shownRows, 50);
  const ready = !!due.data;
  const count = (f: DueFilter) => rows.filter((d) => matchesDue(d, f)).length;
  // the four states as filter chips with their counts; each rule is in exactly one of them
  const chips: { key: DueFilter; label: string; title: string }[] = [
    { key: "all", label: t("All"), title: t("Every rule that is due in the chosen window") },
    { key: "late", label: t("Late"), title: t("Overdue or never verified: the number shown in the menu") },
    { key: "failed", label: t("Failed last check"), title: t("Issues found; not verified until a check is OK") },
    { key: "overdue", label: t("Overdue"), title: t("Past the due date") },
    { key: "never", label: t("Never verified"), title: t("No check recorded yet") },
    { key: "soon", label: t("Due in {n} days", { n: days }), title: t("Verified, due in the chosen window") },
  ];
  const visible = page.shown.map((d) => d.code);
  const allPicked = visible.length > 0 && visible.every((c) => picked.has(c));
  // select-all ticks the loaded rows; when the filter matches more, the bar offers the rest
  const matching = shownRows.map((d) => d.code);
  const allMatching = matching.length > 0 && matching.every((c) => picked.has(c));
  const pickedFailed = rows.filter((d) => picked.has(d.code) && d.issues_at).length;
  const toggle = (code: string) =>
    setPicked((p) => {
      const n = new Set(p);
      if (n.has(code)) n.delete(code);
      else n.add(code);
      return n;
    });
  const toggleAll = () =>
    setPicked((p) => {
      const n = new Set(p);
      for (const c of visible) {
        if (allPicked) n.delete(c);
        else n.add(c);
      }
      return n;
    });
  const reload = () => {
    void due.reload();
    void scores.reload();
  };

  return (
    <>
      {k && (
        <p className="muted small" style={{ margin: 0 }}>
          <strong className="ink">
            {t("Verification health")} {k.verification_health == null ? "–" : `${Math.round(k.verification_health * 100)} %`}
          </strong>
          {" · "}
          {t("{a} of {b} rules verified in time", { a: k.verified_in_time, b: k.operational_rules })}
          {" · "}
          {t("Operational and maintenance rules must be re-tested regularly")}{" "}
          {t("(default every {n} days, per-rule override on the rule page)", { n: k.default_verification_days })}.
        </p>
      )}

      <div className="toolbar stack-sm">
        <div role="group" aria-label={t("Show")} className="chips">
          {chips.map((c) => (
            <button
              key={c.key}
              type="button"
              title={c.title}
              className={"filter-chip tap" + (filter === c.key ? " active" : "")}
              aria-pressed={filter === c.key}
              onClick={() => {
                setFilter(c.key);
                setPicked(new Set());
              }}
            >
              {c.label} <span className="chip-count">{ready ? count(c.key) : "–"}</span>
            </button>
          ))}
        </div>
        <div className="filter-bar">
          <div role="group" aria-label={t("Window")} className="chips">
            {WINDOWS.map((w) => (
              <button
                key={w.days}
                type="button"
                className={"filter-chip tap" + (days === w.days ? " active" : "")}
                aria-pressed={days === w.days}
                onClick={() => setDays(w.days)}
              >
                {w.label}
              </button>
            ))}
          </div>
          <input
            className="input filter-search tap"
            type="search"
            aria-label={t("Search rules")}
            placeholder={t("Search rules")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
      </div>

      {editor && picked.size > 0 && (
        <div className="bulk-bar" role="region" aria-label={t("Selected rules")}>
          <strong aria-live="polite">
            {matching.length > visible.length
              ? t("{a} of {b} selected", { a: picked.size, b: matching.length })
              : t("{n} selected", { n: picked.size })}
          </strong>
          {allPicked && !allMatching && (
            <button type="button" className="link-btn small" onClick={() => setPicked(new Set(matching))}>
              {t("Select all {n} matching", { n: matching.length })}
            </button>
          )}
          <button type="button" className="link-btn small" onClick={() => setPicked(new Set())}>
            {t("Clear selection")}
          </button>
          <span className="bulk-spacer" />
          <button type="button" className="btn btn-sm btn-primary" onClick={() => setBulk(true)}>
            {t("Record check for selected")}
          </button>
        </div>
      )}

      <ErrorNote error={due.error} />
      <div className="card table-card">
        <table className="table table-stack">
          <thead>
            <tr>
              {editor && (
                <th className="cell-check">
                  <input
                    type="checkbox"
                    className="row-check"
                    aria-label={t("Select all shown rules")}
                    checked={allPicked}
                    disabled={!visible.length}
                    onChange={toggleAll}
                  />
                </th>
              )}
              <th>{t("Rule")}</th>
              <th>{t("Last verified")}</th>
              <th>{t("Due")}</th>
              <th>{t("State")}</th>
              {editor && (
                <th>
                  <span className="sr-only">{t("Actions")}</span>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {page.shown.map((d) => (
              <tr key={d.code} className={picked.has(d.code) ? "is-picked" : undefined}>
                {editor && (
                  <td className="cell-check">
                    <input
                      type="checkbox"
                      className="row-check"
                      aria-label={t("Select {code}", { code: d.code })}
                      checked={picked.has(d.code)}
                      onChange={() => toggle(d.code)}
                    />
                  </td>
                )}
                <td>
                  <Link to={`/usecases/l3/${d.code}`} className="rule-link">
                    <span className="mono small muted">
                      {d.code}
                      {/* most due rules are operational; only the exception is named */}
                      {d.lifecycle_status !== "operational" && <> · {STATUS_LABEL[d.lifecycle_status]}</>}
                    </span>
                    <span className="strong-500">{d.name}</span>
                  </Link>
                </td>
                <td className="date" data-label={t("Last verified")}>
                  <span className="nowrap">{fmtDate(d.last_verified_at)}</span>
                  {d.last_verified_by && <span className="muted small date-by">{d.last_verified_by}</span>}
                </td>
                <td className="date nowrap" data-label={t("Due")}>
                  {fmtDate(d.due)}
                </td>
                <td data-label={t("State")}>
                  <DueBadge d={d} />
                </td>
                {editor && (
                  <td className="num cell-action">
                    <button type="button" className="btn btn-sm tap" onClick={() => setVerifying(d.code)}>
                      {t("Record check")}
                    </button>
                  </td>
                )}
              </tr>
            ))}
            {ready && !shownRows.length && (
              <tr className="row-empty">
                <td colSpan={6} className="muted">
                  {rows.length
                    ? t("No rule matches the filter.")
                    : t("Nothing to verify in this window.")}{" "}
                  {!rows.length && (
                    <>
                      <Link to="/verification/campaigns">{t("Plan a campaign")}</Link> · <Link to="/verification/quick-tests">{t("Quick tests")}</Link>
                    </>
                  )}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <ShowMore {...page} />
      </div>

      {verifying && <VerifyDialog level="l3" code={verifying} onClose={() => setVerifying(null)} onSaved={reload} />}
      {bulk && (
        <BulkVerifyRules
          codes={[...picked]}
          failed={pickedFailed}
          // the selection stays when the dialog is cancelled; it is cleared once the checks are recorded
          onClose={() => setBulk(false)}
          onSaved={() => {
            setPicked(new Set());
            reload();
          }}
        />
      )}
    </>
  );
}
