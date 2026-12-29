import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth";
import { ErrorNote, ShowMore, useShowMore } from "../components/ui";
import { fmtDate } from "../lib/format";
import { loadWork, type Work, type WorkItem } from "../lib/work";
import { t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

type Kind = WorkItem["kind"];
const KINDS: { key: "checks" | Kind; label: string; kinds: Kind[] }[] = [
  { key: "checks", label: t("Checks"), kinds: ["rule", "log_source"] },
  { key: "task", label: t("Tasks"), kinds: ["task"] },
  { key: "request", label: t("Detection requests"), kinds: ["request"] },
  { key: "finding", label: t("Findings"), kinds: ["finding"] },
  { key: "exception", label: t("Exceptions"), kinds: ["exception"] },
];

// the most urgent state has the same word as on Due checks; a finding is a detection gap
const URGENCY: Record<WorkItem["urgency"], { label: string; cls: string }> = {
  0: { label: t("Issues found"), cls: "pill pill-bad" },
  1: { label: t("Overdue"), cls: "pill pill-warn" },
  2: { label: t("Open"), cls: "pill pill-muted" },
};

/**
 * Start › My work: everything open in one list (checks, tasks, requests, findings), most urgent
 * first. "Mine" shows what is assigned to me, what I checked last and the log sources I own;
 * requests and findings have no responsible person yet and show under "Team" only.
 */
export default function MyWork() {
  const { user } = useAuth();
  const [params, setParams] = useSearchParams();
  const team = params.get("who") === "team";
  const kind = params.get("type") ?? "";
  const [q, setQ] = useState("");
  const [work, setWork] = useState<Work | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!user) return;
    let live = true;
    setError(null);
    loadWork(user, true)
      .then((w) => live && setWork(w))
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [user?.username, attempt]);
  const retry = () => {
    setWork(null);
    setAttempt((n) => n + 1);
  };
  const set = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace: true });
  };

  const all = work?.items ?? [];
  const scoped = team ? all : all.filter((x) => x.mine);
  const needle = q.trim().toLowerCase();
  const rows = useMemo(() => {
    const kinds = KINDS.find((k) => k.key === kind)?.kinds;
    return scoped.filter(
      (x) => (!kinds || kinds.includes(x.kind)) && (!needle || [x.code, x.title, x.context].join(" ").toLowerCase().includes(needle)),
    );
  }, [scoped, kind, needle]);
  const page = useShowMore(rows, 50);
  const failed = work?.failed ?? [];
  // a list that failed to load has no count: "–" (explained) rather than a reassuring 0
  const countOf = (kinds: Kind[]) =>
    kinds.some((k) => failed.includes(k)) ? (
      <span title={t("Count could not be loaded")}>
        –<span className="sr-only">{t("Count could not be loaded")}</span>
      </span>
    ) : (
      scoped.filter((x) => kinds.includes(x.kind)).length
    );
  const failedLabels = KINDS.filter((k) => k.kinds.some((x) => failed.includes(x))).map((k) => k.label);
  // never "nothing to do" while a list is missing: a failed load is not an empty one
  const emptyText = scoped.length
    ? t("Nothing matches the filter.")
    : failedLabels.length === KINDS.length
      ? t("Nothing could be loaded.")
      : failed.length
        ? t("Nothing open in the lists that loaded.")
        : team
          ? t("Nothing is open. Well done.")
          : t("Nothing is assigned to you. Switch to Team to see all open work.");

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("My work")}<PageHelp /></h1>
          <div className="subtitle">{t("Everything that is open: checks, tasks, detection requests, findings and exceptions. Most urgent first.")}</div>
        </div>
        <div className="row-actions">
          <Link className="btn" to="/tasks">
            {t("All tasks")}
          </Link>
        </div>
      </header>
      <ErrorNote error={error && t("Your work could not be loaded: {error}", { error })} onRetry={retry} />
      <ErrorNote
        error={failedLabels.length ? t("Not loaded, so missing below: {lists}.", { lists: failedLabels.join(", ") }) : null}
        onRetry={retry}
      />

      <section className="toolbar uc-filters" aria-label={t("Filter work")}>
        <div className="segmented" role="radiogroup" aria-label={t("Show")}>
          {(
            [
              [false, t("For me")],
              [true, t("Team")],
            ] as const
          ).map(([k, label]) => (
            <label key={label} className={"segment" + (team === k ? " is-on" : "")}>
              <input type="radio" name="mw-who" checked={team === k} onChange={() => set({ who: k ? "team" : null })} />
              {label}
            </label>
          ))}
        </div>
        <div className="req-statuses" role="group" aria-label={t("Type")}>
          {KINDS.map((k) => (
            <button
              key={k.key}
              type="button"
              className={"filter-chip" + (kind === k.key ? " active" : "")}
              aria-pressed={kind === k.key}
              onClick={() => set({ type: kind === k.key ? null : k.key })}
            >
              {k.label} ({countOf(k.kinds)})
            </button>
          ))}
        </div>
        <span className="grow" />
        <input
          className="input input-sm"
          type="search"
          style={{ minWidth: 220 }}
          aria-label={t("Search")}
          placeholder={t("Search")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </section>

      <section className="card table-card" aria-label={t("Open work")} aria-busy={!work && !error}>
        <table className="table table-stack">
          <thead>
            <tr>
              <th>{t("What")}</th>
              <th>{t("Why")}</th>
              <th>{t("Due")}</th>
              <th>{t("State")}</th>
              <th>
                <span className="sr-only">{t("Actions")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {page.shown.map((x) => (
              <tr key={x.id}>
                <td>
                  <div className="small muted mono">{x.code}</div>
                  <Link to={x.to} className="strong-500">
                    {x.title}
                  </Link>
                </td>
                <td data-label={t("Why")} className="small">
                  {x.context}
                </td>
                <td className="date" data-label={t("Due")}>
                  {x.due ? fmtDate(x.due) : <span className="muted">–</span>}
                </td>
                <td data-label={t("State")}>
                  <span className={URGENCY[x.urgency].cls}>{x.kind === "finding" ? t("Detection gap") : URGENCY[x.urgency].label}</span>
                </td>
                <td className="num cell-action">
                  <Link className="btn btn-sm tap" to={x.to}>
                    {x.action}
                  </Link>
                </td>
              </tr>
            ))}
            {work && !rows.length && (
              <tr className="row-empty">
                <td colSpan={5} className="muted">
                  {emptyText}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {!work && !error && <p className="muted" style={{ padding: 16 }}>{t("Loading…")}</p>}
        <ShowMore {...page} />
      </section>
    </>
  );
}
