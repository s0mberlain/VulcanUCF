import { Link } from "react-router-dom";
import { api, type DriverCoverageReport, type OverviewRequest, type SystemRow, type DueRule, type Kpis, type RecentCommit, type Scores } from "../api";
import { useAuth } from "../auth";
import { CoverageCell } from "../components/Drivers";
import { findException, useLiveExceptions } from "../components/Exceptions";
import { ErrorNote, GapBadge, MetricBars, MetricLegend, useLoad } from "../components/ui";
import { fmtDate, num, pct, today } from "../lib/format";
import { matchesDue } from "../lib/verification";
import { t } from "../i18n";
import { HelpTip, PageHelp, WithHelp } from "../components/HelpTip";
import type { HelpKey } from "../help";

interface Tile {
  label: string;
  value: number | null;
  sub: string;
  /** where the figure comes from */
  to: string;
  /** growth potential shrinks as the detection score grows */
  lower?: boolean;
  /** the ⓘ that explains the figure */
  help: HelpKey;
}

/** The four figures that answer "how well are we covered"; the rest sits under "More figures". */
function kpiTiles(k: Kpis): { main: Tile[]; more: Tile[] } {
  return {
    main: [
      { label: t("SOC detection score"), value: k.soc_detection_score, sub: t("Average weight of applicable L1"), to: "/usecases", help: "soc_score" },
      {
        label: t("Catalogue coverage"),
        value: k.catalogue_coverage,
        sub: t("Same average, L2 without scored rules count as 0"),
        to: "/usecases?view=table",
        help: "catalogue_coverage",
      },
      {
        label: t("Framework completeness"),
        value: k.framework_completeness,
        sub: t("{a} of {b} L2 have scored rules", { a: k.l2_with_scored_rules, b: k.applicable_l2 }),
        to: "/usecases?view=table",
        help: "framework_completeness",
      },
      {
        label: t("Verification health"),
        value: k.verification_health,
        sub: t("{a} of {b} rules verified in time", { a: k.verified_in_time, b: k.operational_rules }),
        to: "/verification/due",
        help: "verification_health",
      },
    ],
    more: [
      {
        label: t("Assessment coverage"),
        value: k.assessment_coverage,
        sub: t("{a} of {b} active rules assessed", { a: k.assessed_rules, b: k.active_rules }),
        to: "/usecases?view=table",
        help: "assessment_coverage",
      },
      {
        label: t("Growth potential"),
        value: k.growth_potential,
        sub: t("Average effectiveness − weight"),
        to: "/priorities",
        lower: true,
        help: "growth_potential",
      },
    ],
  };
}

type Rating = "good" | "fair" | "poor";

/**
 * Rates a key figure so the tile shows at a glance whether it is good or needs work.
 * Higher-is-better figures: good from 70 %, fair from 40 %. Lower-is-better figures are mirrored.
 */
export function rateKpi(value: number | null, lowerIsBetter: boolean): Rating | null {
  if (value === null || value === undefined) return null;
  const score = lowerIsBetter ? 1 - value : value;
  if (score >= 0.7) return "good";
  if (score >= 0.4) return "fair";
  return "poor";
}

const RATING_LABEL: Record<Rating, string> = { good: t("Good"), fair: t("Fair"), poor: t("Poor") };

function dueText(d: Pick<DueRule, "due" | "overdue" | "days_left">): string {
  if (!d.due) return t("Never verified");
  if (d.overdue) return t("{n} days overdue", { n: -(d.days_left ?? 0) });
  return t("Due in {n} days", { n: d.days_left });
}

/** One state per rule: a failed check (clay) outranks overdue or never verified (ochre), which outrank due (neutral). */
export function DueBadge({ d }: { d: Pick<DueRule, "due" | "overdue" | "days_left" | "issues_at"> }) {
  if (d.issues_at)
    return (
      <span className="due-state">
        <span className="badge-gap" title={t("The last check on {date} found issues", { date: fmtDate(d.issues_at) })}>
          {t("Issues found")}
        </span>
        <span className="small muted">{dueText(d)}</span>
      </span>
    );
  if (!d.due || d.overdue) return <span className="pill pill-warn pill-mark">{dueText(d)}</span>;
  return <span className="pill pill-ok">{dueText(d)}</span>;
}

type LoadState = "loading" | "failed" | "ready";

/** One KPI tile: the label links to the list behind the figure. */
function KpiTile({ k, state }: { k: Tile; state: LoadState }) {
  const ready = state === "ready";
  const rating = ready ? rateKpi(k.value, !!k.lower) : null;
  return (
    <div className="card kpi">
      <span className="kpi-label-row">
        <Link to={k.to} className="kpi-label">
          {k.label}
        </Link>
        <HelpTip k={k.help} />
      </span>
      <div className="kpi-head">
        <span className="kpi-value">
          {ready ? (
            pct(k.value)
          ) : state === "failed" ? (
            <span className="value-unknown" title={t("Could not be loaded")}>
              –<span className="sr-only">{t("Could not be loaded")}</span>
            </span>
          ) : (
            <span className="value-loading" aria-hidden="true">…</span>
          )}
        </span>
        {rating && <span className={`kpi-rating rating-${rating}`}>{RATING_LABEL[rating]}</span>}
      </div>
      <div className="bar">
        <div style={{ width: `${Math.round((k.value ?? 0) * 100)}%` }} className={rating ? `rating-${rating}` : ""} />
      </div>
      <span className="kpi-sub">{ready ? k.sub : state === "failed" ? t("Not loaded") : "\u00a0"}</span>
      {k.lower && (
        <span className="kpi-good">
          <span aria-hidden="true">↓</span> {t("Lower is better")}
        </span>
      )}
    </div>
  );
}

/** Work that is waiting, with a link to each list. Shown before the scores. */
function Attention({
  failed,
  overdue,
  never,
  soon,
  requests,
  gaps,
  interviews,
  testGaps,
  tasksLate,
  tasksMine,
  logSources,
  exEnding,
  exOpen,
  state,
  error,
  onRetry,
}: {
  failed: number | null;
  overdue: number | null;
  never: number | null;
  soon: number | null;
  requests: number | null;
  gaps: number | null;
  interviews: number | null;
  testGaps: number | null;
  tasksLate: number | null;
  tasksMine: number | null;
  logSources: number | null;
  exEnding: number | null;
  exOpen: number | null;
  /** ready: everything loaded; partial: some lists failed, the rest is shown */
  state: "loading" | "partial" | "ready";
  error: string | null;
  onRetry: () => void;
}) {
  const items = [
    // ranked: a failed check is a detection gap now; overdue and never verified are next; due soon last
    { n: failed, label: t("rules whose last check found issues"), to: "/verification/due?f=failed", action: t("Show issues found"), tone: "poor" },
    // one row for "late", the same number and word as the Due checks menu entry and chip
    {
      n: overdue === null || never === null ? null : overdue + never,
      label: t("rules late: {overdue} past their check date, {never} never verified", { overdue: overdue ?? 0, never: never ?? 0 }),
      to: "/verification/due?f=late",
      action: t("Show late checks"),
      tone: "fair",
    },
    { n: requests, label: t("open or in-progress detection requests"), to: "/requests", action: t("Show requests") },
    { n: gaps, label: t("uncovered threats in systems"), to: "/systems", action: t("Show systems") },
    { n: interviews, label: t("interviews due"), to: "/systems?due=1", action: t("Show systems") },
    { n: testGaps, label: t("open findings from tests"), to: "/verification/findings", action: t("Show findings") },
    { n: logSources, label: t("log sources overdue or with failed checks"), to: "/verification/due?tab=log-sources", action: t("Show log sources") },
    { n: exOpen, label: t("exceptions expired or reopened"), to: "/exceptions?f=open_again", action: t("Show exceptions") },
    { n: exEnding, label: t("exceptions ending in the next 30 days"), to: "/exceptions?f=ending", action: t("Show exceptions") },
    { n: tasksLate, label: t("tasks past their due date"), to: "/tasks?overdue=1", action: t("Show tasks") },
    { n: tasksMine, label: t("open tasks assigned to you"), to: "/my-work?type=task", action: t("Show my work") },
    { n: soon, label: t("checks due in the next 30 days"), to: "/verification/due?f=soon", action: t("Show due checks") },
  ].filter((x) => x.n) as { n: number; label: string; to: string; action: string; tone?: "poor" | "fair" }[];
  return (
    <section className="card stack-sm attention" aria-labelledby="needh">
      <h2 id="needh">{t("Needs attention")}</h2>
      {state === "partial" && (
        <ErrorNote error={t("Not everything could be loaded, so this list may be incomplete. {reason}", { reason: error ?? "" })} onRetry={onRetry} />
      )}
      {state === "loading" ? (
        <p className="muted small" role="status">
          {t("Loading…")}
        </p>
      ) : items.length === 0 ? (
        // "nothing to do" only when every list answered
        state === "ready" && <p className="muted">{t("Nothing needs attention right now.")}</p>
      ) : (
        <ul className="plain-list attention-list">
          {items.map((x) => (
            <li key={x.label}>
              <strong className={"attention-n" + (x.tone ? ` tone-${x.tone}` : "")}>{x.n}</strong>
              <span className="attention-label">{x.label}</span>
              <Link to={x.to} className="btn btn-sm">
                {x.action}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export default function Dashboard() {
  const scores = useLoad<Scores>(() => api.scores());
  const due = useLoad<DueRule[]>(() => api.due(30));
  const commits = useLoad<RecentCommit[]>(() => api.recentCommits(5));
  const drivers = useLoad<DriverCoverageReport>(() => api.driverCoverage());
  const interviewsDue = useLoad(() => api.systemsDue());
  const requests = useLoad<{ requests: OverviewRequest[] }>(() => api.detectionRequests());
  const systems = useLoad<SystemRow[]>(() => api.systems());
  const testGaps = useLoad(() => api.testGapCount());
  const { user } = useAuth();
  const tasks = useLoad(() => api.tasks());
  const logSources = useLoad(() => api.logSourceStatuses());
  const exceptions = useLoad(() => api.exceptionWork());
  const live = useLiveExceptions();
  const s = scores.data;
  const tiles = kpiTiles(s ? s.kpis : ({} as Kpis));
  // Needs attention is built from these lists; a failed one is named, never shown as "nothing"
  const attentionLoads = [due, requests, systems, interviewsDue, testGaps, tasks, logSources, exceptions];
  const attentionFailed = attentionLoads.filter((l) => l.error !== null);
  const attentionState: "loading" | "partial" | "ready" = attentionFailed.length
    ? "partial"
    : attentionLoads.some((l) => l.data === null)
      ? "loading"
      : "ready";
  const retryAttention = () => attentionFailed.forEach((l) => void l.reload());
  const scoreState: LoadState = s ? "ready" : scores.error ? "failed" : "loading";

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Home")}<PageHelp /></h1>
          <div className="subtitle">
            {t("Workspace: Default SOC")}
            {s &&
              ` · ${s.l1.length} L1 · ${s.l2.length} L2 · ${s.l1.reduce((a, x) => a + x.rules, 0)} ${t("L3 rules")}`}
          </div>
        </div>
        <div className="row-actions">
          <a className="btn" href="/api/report.pdf" download>
            {t("Download PDF report")}
          </a>
          {/* the day starts here: the one primary action on Home */}
          <Link className="btn btn-primary" to="/my-work">
            {t("Open my work")}
          </Link>
        </div>
      </header>

      <ErrorNote error={scores.error} onRetry={() => void scores.reload()} />

      <Attention
        state={attentionState}
        error={attentionFailed[0]?.error ?? null}
        onRetry={retryAttention}
        failed={due.data ? due.data.filter((d) => matchesDue(d, "failed")).length : null}
        overdue={due.data ? due.data.filter((d) => matchesDue(d, "overdue")).length : null}
        never={due.data ? due.data.filter((d) => matchesDue(d, "never")).length : null}
        soon={due.data ? due.data.filter((d) => matchesDue(d, "soon")).length : null}
        requests={
          requests.data ? requests.data.requests.filter((r) => !r.archived && (r.status === "open" || r.status === "in_progress")).length : null
        }
        gaps={systems.data ? systems.data.reduce((a, x) => a + x.gaps, 0) : null}
        interviews={interviewsDue.data?.due ?? null}
        testGaps={testGaps.data?.open ?? null}
        tasksLate={tasks.data ? tasks.data.filter((x) => x.overdue).length : null}
        tasksMine={tasks.data ? tasks.data.filter((x) => x.assignee === user?.username).length : null}
        logSources={logSources.data ? logSources.data.filter((x) => x.status === "overdue" || (x.status === "issues" && !findException(live, "log_source", x.id)?.accepted)).length : null}
        exEnding={exceptions.data?.ending ?? null}
        exOpen={exceptions.data?.open_again ?? null}
      />

      <section className="stack-sm" aria-labelledby="kpih">
        <h2 id="kpih">
          <WithHelp k="rating">{t("Key figures")}</WithHelp>
        </h2>
        <div className="kpi-grid kpi-grid-4">
          {tiles.main.map((k) => (
            <KpiTile key={k.label} k={k} state={scoreState} />
          ))}
        </div>
        {s && <p className="muted small">{t("Figures as of {date}.", { date: fmtDate(today()) })}</p>}
        <details className="kpi-more">
          <summary>{t("More figures")}</summary>
          <div className="kpi-grid kpi-grid-4">
            {tiles.more.map((k) => (
              <KpiTile key={k.label} k={k} state={scoreState} />
            ))}
          </div>
        </details>
      </section>

      <section className="card" aria-labelledby="l1h">
          <div className="section-head">
            <h2 id="l1h">{t("Detection per L1 use case")}</h2>
            <MetricLegend />
          </div>
          <div className="scroll-x">
            <table className="table table-plain">
              <thead>
                <tr>
                  <th>{t("L1 use case")}</th>
                  <th className="num">L2</th>
                  <th className="num">L3</th>
                  <th style={{ width: "34%" }}>{t("Eff / Impl / Cov")}</th>
                  <th className="num">
                    <WithHelp k="weight">{t("Weight")}</WithHelp>
                  </th>
                  <th className="num">
                    <WithHelp k="potential">{t("Potential")}</WithHelp>
                  </th>
                </tr>
              </thead>
              <tbody>
                {s?.l1.map((r) => (
                  <tr key={r.code} className={r.applicable ? "" : "row-muted"}>
                    <td>
                      <Link className="code-link" to={`/usecases?l1=${r.code}`}>
                        <span className="code-tag">{r.code}</span>
                        <span>{r.name}</span>
                      </Link>
                    </td>
                    <td className="num">
                      {r.scored_l2}/{r.l2_count}
                    </td>
                    <td className="num">{r.rules}</td>
                    <td>
                      {!r.applicable ? (
                        <span className="muted">{t("Not applicable")}</span>
                      ) : r.weight === null ? (
                        <GapBadge>
                          {t("Detection gap ·")} {r.rules ? t("no scored rules") : t("no rules yet")}
                        </GapBadge>
                      ) : (
                        <MetricBars e={r.effectiveness} i={r.implementation} c={r.coverage} />
                      )}
                    </td>
                    <td className="num strong">{num(r.weight)}</td>
                    <td className="num">{num(r.potential)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="muted small">
            {t(
              "L2 column: use cases with scored rules / all. Only operational and maintenance rules with all three metrics count.",
            )}
          </p>
      </section>

      <section className="card stack-sm" aria-labelledby="ch">
        <h2 id="ch">{t("Recent config commits")}</h2>
        <ErrorNote error={commits.error} onRetry={() => void commits.reload()} />
        {commits.data && !commits.data.length && <p className="muted small">{t("No configurations yet.")}</p>}
        <ul className="link-list">
          {commits.data?.map((c) => (
            <li key={c.sha}>
              <Link to={c.level === "l3" ? `/usecases/l3/${c.code}` : `/usecases?l2=${c.code}`}>
                <span className="mono small ink-2" style={{ paddingTop: 1 }}>
                  {c.short}
                </span>
                <span className="stack grow">
                  <span className="strong-500">{c.message}</span>
                  <span className="small muted">
                    {c.code} r{c.rev} · {c.author} · {fmtDate(c.created_at)}
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
      <DriverCoverageCards data={drivers.data} error={drivers.error} onRetry={() => void drivers.reload()} />
    </>
  );
}

function DriverCoverageCards({
  data,
  error,
  onRetry,
}: {
  data: DriverCoverageReport | null;
  error: string | null;
  onRetry: () => void;
}) {
  return (
    <div className="two-col even">
      <section className="card table-card" aria-labelledby="bdc">
        <div className="table-title section-head">
          <h2 id="bdc">
            <WithHelp k="driver_coverage">{t("Coverage per business driver")}</WithHelp>
          </h2>
          <Link to="/settings/drivers" className="small">
            {t("Drivers")}
          </Link>
        </div>
        <ErrorNote error={error} onRetry={onRetry} />
        <div className="scroll-x">
        <table className="table table-compact">
          <thead>
            <tr>
              <th>{t("Business driver")}</th>
              <th className="num">L2</th>
              <th style={{ width: "38%" }}>{t("Coverage")}</th>
            </tr>
          </thead>
          <tbody>
            {data?.business.map((d) => (
              <tr key={d.id}>
                <td>
                  <Link className="code-link" to={`/usecases?bd=${encodeURIComponent(d.code)}&view=table`}>
                    <span className="code-tag">{d.code}</span>
                    <span>{d.name}</span>
                  </Link>
                </td>
                <td className="num">{d.l2_count}</td>
                <td>
                  <CoverageCell d={d} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </section>
      <section className="card table-card" aria-labelledby="csc">
        <div className="table-title section-head">
          <h2 id="csc">
            <WithHelp k="driver_coverage">{t("Coverage per compliance source")}</WithHelp>
          </h2>
        </div>
        <div className="scroll-x">
        <table className="table table-compact">
          <thead>
            <tr>
              <th>{t("Compliance source")}</th>
              <th className="num">{t("Linked")}</th>
              <th className="num">L2</th>
              <th style={{ width: "38%" }}>{t("Coverage")}</th>
            </tr>
          </thead>
          <tbody>
            {data?.sources.map((x) => (
              <tr key={x.id}>
                <td>
                  <Link to={`/usecases?src=${x.id}&view=table`}>{x.name}</Link>
                  {x.gap_drivers > 0 && (
                    <div className="small muted">
                      {t("Requirements without a use case: {n}", { n: x.gap_drivers })}
                    </div>
                  )}
                </td>
                <td className="num">
                  {x.linked_drivers}/{x.drivers}
                </td>
                <td className="num">{x.l2_count}</td>
                <td>
                  <CoverageCell
                    d={{ coverage: x.coverage, gap: x.l2_count === 0, low: x.coverage !== null && x.coverage < data.low_threshold }}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
        {data && (
          <p className="muted small" style={{ padding: "0 16px 12px" }}>
            {t("Coverage = average weight of the linked L2 use cases; L2 without scored rules count as 0. Below {p} is low.", {
              p: pct(data.low_threshold),
            })}
          </p>
        )}
      </section>
    </div>
  );
}
