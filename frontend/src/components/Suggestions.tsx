import { Fragment, useEffect, useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type BusinessDriver,
  type ComplianceSource,
  type L2,
  type Suggestion,
  type SuggestionSnooze,
  type UnlockOption,
} from "../api";
import { useAuth } from "../auth";
import { LEVEL_LABEL } from "./DataComponents";
import { ErrorNote, Modal, ShowMore, useLoad, useShowMore, DateInput } from "./ui";
import { fmtDate } from "../lib/format";
import { attackUrl } from "../lib/attack";
import type { L3Prefill } from "./NewRuleDialog";
import { t } from "../i18n";
import { acceptedText, exceptionHref, newExceptionHref } from "../lib/exceptions";
import { ExceptionMark, useLiveExceptions } from "./Exceptions";

const PLATFORM_KEY = "vulcan.suggestions.platforms";

/** Which suggestion rows the list shows; each figure tile above the list picks one (issue #100). */
export type SuggestionFilter = "all" | "suggest" | "covered" | "unproven";
const GAP_PRIORITY = 4;

function storedPlatforms(): string[] | null {
  try {
    const v = JSON.parse(localStorage.getItem(PLATFORM_KEY) ?? "null");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string") : null;
  } catch {
    return null;
  }
}

const pct = (x: number) => `${Math.round(x * 100)} %`;
const num = (x: number) => (Number.isInteger(x) ? String(x) : x.toFixed(1));
const boostPct = (b: number) => Math.round((b - 1) * 100);
const effective = (s: Suggestion) => s.risk_used * s.boost;

function unlockText(o: UnlockOption) {
  return o.kind === "raise"
    ? t("raise from {from} to {to}", { from: LEVEL_LABEL[o.from_level], to: LEVEL_LABEL[o.level] })
    : t("new log source, delivers it {level}", { level: LEVEL_LABEL[o.level].toLowerCase() });
}

/**
 * ATT&CK techniques the mapped log sources can see, ranked by data coverage, risk and threat
 * driver boost (Suggestions), and high-priority techniques without a use case (Gaps).
 */
export default function Suggestions({
  l2s,
  drivers,
  sources,
  logSource,
  onLogSource,
  editor,
  mode,
  onMode: setMode,
  onCreate,
}: {
  l2s: L2[];
  drivers: BusinessDriver[];
  sources: ComplianceSource[];
  logSource: number | null;
  onLogSource: (id: number | null) => void;
  editor: boolean;
  /** suggestions, or the coverage gaps (high-priority techniques without a use case) */
  mode: "suggestions" | "gaps";
  onMode: (m: "suggestions" | "gaps") => void;
  onCreate: (p: L3Prefill) => void;
}) {
  const { can } = useAuth();
  const [plats, setPlats] = useState<string[] | null>(storedPlatforms);
  const res = useLoad(() => api.suggestions(plats ?? [], logSource), [JSON.stringify(plats), logSource]);
  const [driver, setDriver] = useState("any");
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<SuggestionFilter>("all");
  const [open, setOpen] = useState<string | null>(null);
  const [showSnoozed, setShowSnoozed] = useState(false);
  const [snoozing, setSnoozing] = useState<Suggestion | null>(null);
  const [wakeError, setWakeError] = useState<string | null>(null);
  const wake = async (s: Suggestion) => {
    setWakeError(null);
    try {
      await api.wakeSuggestion(s.id);
      await res.reload();
    } catch (err) {
      setWakeError((err as Error).message);
    }
  };

  // First visit: every platform except PRE (techniques before the attack, nothing to log).
  useEffect(() => {
    if (plats === null && res.data) setPlats(res.data.platforms.filter((p) => p !== "PRE"));
  }, [plats, res.data]);
  const togglePlat = (p: string) => {
    const all = res.data?.platforms ?? [];
    const cur = new Set(plats ?? all);
    if (cur.has(p)) cur.delete(p);
    else cur.add(p);
    const next = all.filter((x) => cur.has(x));
    if (!next.length) return;
    setPlats(next);
    localStorage.setItem(PLATFORM_KEY, JSON.stringify(next));
  };

  const actors = useMemo(
    () => [...new Set(res.data?.techniques.flatMap((x) => x.actors) ?? [])].sort((a, b) => a.localeCompare(b)),
    [res.data],
  );
  const cdName = useMemo(
    () =>
      new Map<string, string>(
        sources.flatMap((s) => s.drivers.map((c) => [`cd:${c.id}`, `${s.name} ${c.ref}${c.name ? ` · ${c.name}` : ""}`] as const)),
      ),
    [sources],
  );
  const driverName = (d: string) => cdName.get(d) ?? `${d} · ${drivers.find((x) => x.code === d)?.name ?? ""}`;

  const needle = q.trim().toLowerCase();
  const rows = useMemo(() => {
    const list = res.data?.techniques ?? [];
    return list.filter((s) => {
      if (driver === "any" && !s.drivers.length && !s.actors.length) return false;
      if (driver.startsWith("bd:") && !s.drivers.includes(driver.slice(3))) return false;
      if (driver.startsWith("cd:") && !s.drivers.includes(driver)) return false;
      if (driver.startsWith("actor:") && !s.actors.includes(driver.slice(6))) return false;
      if (needle && !`${s.id} ${s.name} ${s.parent_name ?? ""} ${s.tactics.join(" ")}`.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [res.data, driver, needle]);

  const detectable = rows.filter((r) => r.coverage > 0);
  const suggested = detectable.filter((r) => r.state === "suggest" && !r.snooze);
  const snoozedCount = detectable.filter((r) => r.snooze).length;
  const covered = detectable.filter((r) => r.state === "covered");
  const unproven = rows.filter((r) => r.state === "unproven");
  const gaps = useMemo(
    () =>
      rows
        .filter((r) => r.state === "suggest" && effective(r) >= GAP_PRIORITY)
        // snoozed gaps stay listed (a hidden gap is a hidden risk), marked and last
        .sort(
          (a, b) =>
            Number(!!a.snooze) - Number(!!b.snooze) ||
            effective(b) - effective(a) ||
            a.coverage - b.coverage ||
            a.id.localeCompare(b.id),
        ),
    [rows],
  );
  const listed = useMemo(
    () => listSuggestions(rows, filter, showSnoozed),
    [rows, filter, showSnoozed],
  );
  /** A tile click shows its rows; clicking the active tile again shows all detectable ones. */
  const pick = (f: SuggestionFilter) => {
    setMode("suggestions");
    setFilter((cur) => (mode === "suggestions" && cur === f ? "all" : f));
  };
  const tileOn = (f: SuggestionFilter) => mode === "suggestions" && filter === f;
  const page = useShowMore(mode === "suggestions" ? listed : gaps, 50);
  // rank among the open suggestions only (snoozed ones shown in place keep no rank)
  const rank = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of listed) if (r.state !== "covered" && !r.snooze) m.set(r.id, m.size + 1);
    return m;
  }, [listed]);
  const lsName = res.data?.log_sources.find((l) => l.id === logSource)?.name;
  const mapped = res.data?.log_sources.filter((l) => l.mapped > 0).length ?? 0;

  const create = (s: Suggestion) => {
    const seen = new Set<string>();
    const choices = [
      ...(s.l2 ? [{ ...s.l2, hint: t("mapped") }] : []),
      ...s.closest.map((c) => ({ ...c, hint: t("closest match") })),
      ...l2s.map((x) => ({ code: x.code, name: x.name, hint: "" })),
    ].filter((c) => !seen.has(c.code) && !!seen.add(c.code));
    const ls = new Set<string>();
    for (const c of s.components) for (const src of c.sources) ls.add(src.name);
    onCreate({
      name: t("Detect {name}", { name: s.name }),
      technique: s.id,
      techniqueName: s.parent_name ? `${s.parent_name}: ${s.name}` : s.name,
      logSources: [...ls].sort((a, b) => a.localeCompare(b)),
      choices,
    });
  };

  return (
    <section className="stack" aria-label={t("Use case suggestions")}>
      <ErrorNote error={res.error} />
      <section className="card stack-sm" aria-label={t("Suggestion filters")}>
        <div className="sg-head">
          <span className="small muted grow">
            {mode === "suggestions"
              ? t("Techniques your log sources can see, ranked by data component coverage, risk level and threat driver boost.")
              : t("High-priority techniques without a use case, and which log source would deliver the missing data.")}
          </span>
          <input
            className="input input-sm"
            type="search"
            style={{ maxWidth: 240 }}
            placeholder={t("Find technique or tactic")}
            aria-label={t("Find technique or tactic")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
        <div className="sg-filters">
          <div className="field">
            {t("Platform")}
            <div className="plat-chips" role="group" aria-label={t("Platform")}>
              {(res.data?.platforms ?? []).map((p) => {
                const on = (plats ?? res.data?.platforms ?? []).includes(p);
                return (
                  <button
                    key={p}
                    type="button"
                    className={"filter-chip filter-chip-sm" + (on ? " active" : "")}
                    aria-pressed={on}
                    onClick={() => togglePlat(p)}
                  >
                    {p}
                  </button>
                );
              })}
            </div>
          </div>
          <label className="field">
            {t("Threat drivers")}
            <select className="input input-sm" value={driver} onChange={(e) => setDriver(e.target.value)}>
              <option value="any">{t("Linked to any of our drivers or threat actors")}</option>
              <option value="all">{t("All techniques")}</option>
              {drivers.length > 0 && (
                <optgroup label={t("Business drivers")}>
                  {drivers.map((d) => (
                    <option key={d.code} value={`bd:${d.code}`}>
                      {d.code} · {d.name}
                    </option>
                  ))}
                </optgroup>
              )}
              {cdName.size > 0 && (
                <optgroup label={t("Compliance drivers")}>
                  {[...cdName.entries()].map(([k, label]) => (
                    <option key={k} value={k}>
                      {label}
                    </option>
                  ))}
                </optgroup>
              )}
              {actors.length > 0 && (
                <optgroup label={t("Threat actors")}>
                  {actors.map((a) => (
                    <option key={a} value={`actor:${a}`}>
                      {a}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          </label>
          <label className="field">
            {t("Log source")}
            <select
              className="input input-sm"
              value={logSource ?? ""}
              onChange={(e) => onLogSource(e.target.value ? Number(e.target.value) : null)}
            >
              <option value="">{t("All log sources")}</option>
              {res.data?.log_sources.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name}
                  {l.mapped ? "" : ` (${t("not mapped")})`}
                </option>
              ))}
            </select>
          </label>
          {mode === "suggestions" && (filter === "all" || filter === "suggest") && (
            <label className="small checkbox-row">
              <input type="checkbox" checked={showSnoozed} onChange={(e) => setShowSnoozed(e.target.checked)} />{" "}
              {t("Show snoozed ({n})", { n: snoozedCount })}
            </label>
          )}
        </div>
        {lsName && (
          <div className="note-box row-actions start" role="status">
            <span className="grow">{t("Showing only what {name} delivers. Coverage counts this log source alone.", { name: lsName })}</span>
            <button type="button" className="btn btn-sm" onClick={() => onLogSource(null)}>
              {t("Show all log sources")}
            </button>
          </div>
        )}
        {res.data && (
          <div className="small muted">
            {t("MITRE ATT&CK data of {date} ({source}).", {
              date: res.data.attack.version,
              source:
                res.data.attack.source === "bundled"
                  ? t("bundled")
                  : res.data.attack.source === "online"
                    ? t("updated online")
                    : t("imported"),
            })}{" "}
            {can("admin") && <Link to="/settings/attack">{t("Change in Settings")}</Link>}
          </div>
        )}
      </section>

      {res.data && !mapped && (
        <div className="note-box" role="status">
          {t("No log source has data components yet. Map them on the Log sources page; suggestions appear as soon as one is mapped.")}{" "}
          <Link to="/log-sources">{t("Open log sources")}</Link>
        </div>
      )}

      {res.data && (
        <section className="kpi-grid" aria-label={t("Suggestion figures")}>
          <button
            type="button"
            className={"card kpi kpi-btn" + (tileOn("all") ? " active" : "")}
            aria-pressed={tileOn("all")}
            onClick={() => pick("all")}
          >
            <span className="kpi-label">{t("Detectable techniques")}</span>
            <span className="kpi-value">{detectable.length}</span>
            <span className="kpi-sub">{t("of {n} in scope have at least one data component", { n: rows.length })}</span>
          </button>
          <button
            type="button"
            className={"card kpi kpi-btn" + (tileOn("suggest") ? " active" : "")}
            aria-pressed={tileOn("suggest")}
            onClick={() => pick("suggest")}
          >
            <span className="kpi-label">{t("Suggested, no use case yet")}</span>
            <span className="kpi-value">{suggested.length}</span>
            <span className="kpi-sub">
              {t("{n} with 75 % or more of the data", { n: suggested.filter((r) => r.coverage >= 0.75).length })}
              {snoozedCount > 0 && ` · ${t("{n} snoozed", { n: snoozedCount })}`}
            </span>
          </button>
          <button
            type="button"
            className={"card kpi kpi-btn" + (tileOn("covered") ? " active" : "")}
            aria-pressed={tileOn("covered")}
            onClick={() => pick("covered")}
          >
            <span className="kpi-label">{t("Already covered")}</span>
            <span className="kpi-value">{covered.length}</span>
            <span className="kpi-sub">{t("A rule exists and the data is mapped")}</span>
          </button>
          <button
            type="button"
            className={"card kpi kpi-btn" + (tileOn("unproven") ? " active" : "")}
            aria-pressed={tileOn("unproven")}
            onClick={() => pick("unproven")}
          >
            <span className="kpi-label">{t("Data present, detection unproven")}</span>
            <span className="kpi-value">{unproven.length}</span>
            <span className="kpi-sub">{t("A tested rule failed although the data is there")}</span>
          </button>
          <button
            type="button"
            className={"card kpi kpi-btn" + (mode === "gaps" ? " active" : "")}
            aria-pressed={mode === "gaps"}
            onClick={() => setMode("gaps")}
          >
            <span className="kpi-label">{t("Coverage gaps")}</span>
            <span className="kpi-value">{gaps.length}</span>
            <span className="kpi-sub">
              {t("Risk {n} or more (after driver boost) without a use case", { n: GAP_PRIORITY })}
            </span>
          </button>
        </section>
      )}

      {res.loading && !res.data && <p className="muted">{t("Loading…")}</p>}
      <ErrorNote error={wakeError} />

      {res.data && mode === "suggestions" && (
        <>
          <div className="card table-card">
            <table className="table sg-table">
              <thead>
                <tr>
                  <th style={{ width: 56 }}>
                    #<div className="small muted">{t("score")}</div>
                  </th>
                  <th>{t("Technique")}</th>
                  <th>
                    {t("Data components")} <span className="small muted">{t("covered / needed")}</span>
                  </th>
                  <th>{t("Use case category")}</th>
                  <th>{t("Boost")}</th>
                  <th>{t("State")}</th>
                  <th>
                    <span className="sr-only">{t("Actions")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {page.shown.map((s) => {
                  const isOpen = open === s.id;
                  return (
                    <Fragment key={s.id}>
                      <tr className={(s.state === "covered" || s.snooze ? "row-covered " : "") + (isOpen ? "row-open" : "")}>
                        <td className="rank">
                          {rank.get(s.id) ?? "–"}
                          <div className="small">{Math.round(s.score)}</div>
                        </td>
                        <td style={{ minWidth: 200 }}>
                          <button
                            type="button"
                            className="link-btn strong-500"
                            aria-expanded={isOpen}
                            onClick={() => setOpen(isOpen ? null : s.id)}
                          >
                            {s.parent_name ? `${s.parent_name}: ${s.name}` : s.name}
                          </button>
                          <div className="small muted">
                            <TechId id={s.id} /> · {s.tactics.join(", ")} ·{" "}
                            {s.risk ? t("risk {n}", { n: s.risk }) : t("risk {n} (default)", { n: s.risk_used })}
                          </div>
                        </td>
                        <td style={{ minWidth: 230 }}>
                          <Coverage s={s} />
                          <div>
                            {s.components.map((c) => (
                              <span
                                key={c.id}
                                className={`dc-chip ${c.level}`}
                                title={
                                  c.sources.length
                                    ? t("{name}: {level} via {list}", {
                                        name: c.name,
                                        level: LEVEL_LABEL[c.level],
                                        list: c.sources.map((x) => x.name).join(", "),
                                      })
                                    : t("{name}: no log source", { name: c.name })
                                }
                              >
                                {c.level === "none" ? "✕ " : ""}
                                {c.name}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td style={{ minWidth: 150 }}>
                          <L2Cell s={s} />
                        </td>
                        <td>
                          {s.boost > 1 ? (
                            <>
                              <span className="boost" title={[...s.drivers.map(driverName), ...s.actors].join(", ")}>
                                +{boostPct(s.boost)} %
                              </span>
                              <div className="small muted">{t("{n} drivers", { n: s.drivers.length })}</div>
                            </>
                          ) : (
                            <span className="muted">–</span>
                          )}
                        </td>
                        <td style={{ minWidth: 140 }}>
                          <StateCell s={s} />
                        </td>
                        <td className="cell-action">
                          <Action
                            s={s}
                            editor={editor}
                            onCreate={create}
                            onSnooze={setSnoozing}
                            onWake={wake}
                            onDetails={() => setOpen(isOpen ? null : s.id)}
                          />
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="sg-detail">
                          <td />
                          <td colSpan={6}>
                            <Detail
                              s={s}
                              driverName={driverName}
                              editor={editor}
                              onCreate={create}
                              onSnooze={setSnoozing}
                              onWake={wake}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {!listed.length && (
                  <tr className="row-empty">
                    <td colSpan={7} className="muted">
                      {filter === "covered" || filter === "unproven"
                        ? t("No technique in this group for the current filters.")
                        : t("No technique matches. Map data components on a log source, or widen the platform or driver filter.")}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            <ShowMore {...page} />
          </div>
          <p className="small muted">
            {t(
              "Score = data coverage (Full 1, Partial ½ of the needed components) × risk level ÷ 5 × (1 + driver boost). The risk level comes from the mapped L2 use case (or the closest one, else 3); the boost is 10 % per linked driver, at most 50 %, as on the Priorities page. Techniques that already have a rule are listed last.",
            )}
          </p>
        </>
      )}

      {res.data && mode === "gaps" && <Gaps gaps={gaps} page={page} editor={editor} onCreate={create} onWake={wake} />}
      {snoozing && (
        <SnoozeDialog
          s={snoozing}
          onClose={() => setSnoozing(null)}
          onSaved={() => {
            setSnoozing(null);
            void res.reload();
          }}
        />
      )}
    </section>
  );
}

/**
 * The rows of the suggestion list for a tile filter: techniques with data (coverage above 0),
 * best score first; in "all", techniques that already have a rule come last. Snoozed
 * suggestions only show when asked for (issue #96).
 */
export function listSuggestions(rows: Suggestion[], filter: SuggestionFilter, showSnoozed: boolean): Suggestion[] {
  const order = (r: Suggestion) => (r.state === "covered" ? 1 : 0);
  return rows
    .filter((r) => r.coverage > 0 && (filter === "all" || r.state === filter) && (showSnoozed || !r.snooze))
    .sort((a, b) => order(a) - order(b) || b.score - a.score);
}

/** Technique ID linking to its page on attack.mitre.org (issue #95). */
function TechId({ id }: { id: string }) {
  return (
    <a
      className="tech-idc tech-link"
      href={attackUrl(id)}
      target="_blank"
      rel="noreferrer"
      title={t("Open {id} on attack.mitre.org", { id })}
      aria-label={t("Open {id} on attack.mitre.org", { id })}
    >
      {id}
      <span aria-hidden="true"> ↗</span>
    </a>
  );
}

function Coverage({ s }: { s: Suggestion }) {
  return (
    <div className="cov-line">
      <span className="dc-mini" style={{ width: 90 }} aria-hidden="true">
        <span className={s.coverage >= 0.75 ? "f" : "p"} style={{ width: `${s.coverage * 100}%` }} />
      </span>
      <span className="cov-num">
        {num(s.points)}/{s.total}
      </span>
      {s.partial > 0 && <span className="small muted">{t("({n} partial)", { n: s.partial })}</span>}
    </div>
  );
}

function L2Cell({ s }: { s: Suggestion }) {
  if (s.l2)
    return (
      <>
        <span className="code-tag">{s.l2.code}</span> <span className="small">{s.l2.name}</span>
      </>
    );
  return (
    <>
      <span className="pill pill-none">{t("Unmapped")}</span>
      {s.closest.length > 0 && (
        <div className="small muted" style={{ marginTop: 4 }}>
          {t("Closest: {list}", { list: s.closest.map((c) => c.code).join(", ") })}
        </div>
      )}
    </>
  );
}

function StateCell({ s }: { s: Suggestion }) {
  if (s.state === "covered")
    return (
      <>
        <span className="pill status-operational">{t("Already covered")}</span>
        <div className="small muted" style={{ marginTop: 4 }}>
          {s.rules.map((r, i) => (
            <Fragment key={r.code}>
              {i > 0 && ", "}
              <Link className="mono" to={`/usecases/l3/${r.code}`}>
                {r.code}
              </Link>
            </Fragment>
          ))}
        </div>
      </>
    );
  if (s.state === "unproven" && s.failed_rule)
    return (
      <>
        <span className="pill pill-unproven">{t("Data present, detection unproven")}</span>
        <div className="small muted" style={{ marginTop: 4 }}>
          {t("{code} failed its last test", { code: s.failed_rule.code })}
        </div>
      </>
    );
  if (s.snooze) return <SnoozePill z={s.snooze} />;
  return <span className="pill pill-warn">{t("Suggestion")}</span>;
}

function SnoozePill({ z }: { z: SuggestionSnooze }) {
  if (z.exception)
    return (
      <Link className="pill chip-link pill-accepted" to={exceptionHref(z.exception)}>
        {acceptedText("technique", z.until)}
      </Link>
    );
  return (
    <span className="pill pill-muted" title={t("{user}: {reason}", { user: z.by, reason: z.reason })}>
      {t("Snoozed until {date}", { date: fmtDate(z.until) })}
    </span>
  );
}

const SNOOZE_CHOICES = [
  ["30", t("30 days")],
  ["90", t("90 days")],
  ["180", t("6 months")],
  ["date", t("Until a date")],
] as const;

function isoDay(d: Date) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}
function inDays(n: number) {
  const d = new Date();
  d.setDate(d.getDate() + n);
  return isoDay(d);
}

/** Postpone a suggestion, or set it aside as not applicable, for the whole team (issue #96). */
function SnoozeDialog({ s, onClose, onSaved }: { s: Suggestion; onClose: () => void; onSaved: () => void }) {
  const [choice, setChoice] = useState<(typeof SNOOZE_CHOICES)[number][0]>("90");
  const [date, setDate] = useState(inDays(30));
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const until = choice === "date" ? date : inDays(Number(choice));
      await api.snoozeSuggestion(s.id, { until, reason: reason.trim() });
      onSaved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={t("Snooze {id}", { id: s.id })} open onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorNote error={error} />
        <p className="muted small" style={{ margin: 0 }}>
          {t(
            "{name} is hidden from the suggestions for everyone until the date. It stays visible under Coverage gaps, marked as snoozed, and can be woken at any time.",
            { name: s.parent_name ? `${s.parent_name}: ${s.name}` : s.name },
          )}
        </p>
        <p className="small" style={{ margin: 0 }}>
          {t("Does it not occur in your environment at all?")}{" "}
          <Link to={newExceptionHref("technique", s.id)}>{t("Ask for an exception: not applicable")}</Link>
        </p>
        <fieldset className="radio-row">
          <legend>{t("Snooze for")}</legend>
          {SNOOZE_CHOICES.map(([k, label]) => (
            <label key={k}>
              <input type="radio" name="snooze-for" checked={choice === k} onChange={() => setChoice(k)} />
              {label}
            </label>
          ))}
        </fieldset>
        {choice === "date" && (
          <label className="field">
            {t("Until")}
            <DateInput
              className="input"

              required
              min={inDays(1)}
              value={date}
              onChange={(e) => setDate(e.target.value)}
            />
          </label>
        )}
        <label className="field">
          {t("Reason")} *
          <textarea
            className="input textarea"
            rows={3}
            required
            maxLength={500}
            value={reason}
            placeholder={t("e.g. log source planned for Q2")}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {t("Cancel")}
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy || !reason.trim()}>
            {t("Snooze")}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function Action({
  s,
  editor,
  onCreate,
  onSnooze,
  onWake,
  onDetails,
}: {
  s: Suggestion;
  editor: boolean;
  onCreate: (s: Suggestion) => void;
  onSnooze: (s: Suggestion) => void;
  onWake: (s: Suggestion) => void;
  onDetails: () => void;
}) {
  if (s.snooze?.exception)
    return (
      <Link className="btn btn-sm" to={exceptionHref(s.snooze.exception)}>
        {t("Open exception")}
      </Link>
    );
  if (s.snooze && editor)
    return (
      <button type="button" className="btn btn-sm" onClick={() => onWake(s)}>
        {t("Wake now")}
      </button>
    );
  if (s.state === "unproven" && s.failed_rule)
    return (
      <Link className="btn btn-sm" to={`/usecases/l3/${s.failed_rule.code}`}>
        {t("Improve rule")}
      </Link>
    );
  if (s.state === "covered" || !editor)
    return (
      <button type="button" className="btn btn-sm" onClick={onDetails}>
        {t("Details")}
      </button>
    );
  return (
    <div className="stack-xs">
      <button type="button" className="btn btn-sm btn-primary" onClick={() => onCreate(s)}>
        {t("Create use case")}
      </button>
      <button type="button" className="btn btn-sm" onClick={() => onSnooze(s)}>
        {t("Snooze")}
      </button>
      <NotApplicable id={s.id} />
    </div>
  );
}

/** "Not applicable", or the exception that is still waiting for its second person. */
function NotApplicable({ id }: { id: string }) {
  return <ExceptionMark quiet kind="technique" id={id} list={useLiveExceptions()} />;
}

function Detail({
  s,
  driverName,
  editor,
  onCreate,
  onSnooze,
  onWake,
}: {
  s: Suggestion;
  driverName: (d: string) => string;
  editor: boolean;
  onCreate: (s: Suggestion) => void;
  onSnooze: (s: Suggestion) => void;
  onWake: (s: Suggestion) => void;
}) {
  const unlock = new Map(s.unlock.map((u) => [u.component, u.options]));
  const fr = s.failed_rule?.failed;
  return (
    <div className="sg-detail-grid">
      <div>
        <h3>{t("Data components needed by {id}", { id: s.id })}</h3>
        <table className="dc-src-table">
          <thead>
            <tr>
              <th>{t("Component")}</th>
              <th>{t("Best level")}</th>
              <th>{t("Delivered by")}</th>
            </tr>
          </thead>
          <tbody>
            {s.components.map((c) => {
              const opt = unlock.get(c.id)?.[0];
              return (
                <tr key={c.id}>
                  <td>
                    {c.name}
                    <div className="small muted">{c.group}</div>
                  </td>
                  <td>
                    <span className={`dc-chip ${c.level}`}>{LEVEL_LABEL[c.level]}</span>
                  </td>
                  <td className="small">
                    {c.sources.map((x) => (
                      <div key={x.id}>
                        <Link to="/log-sources">{x.name}</Link>{" "}
                        <span className="muted">
                          {LEVEL_LABEL[x.level]}
                          {x.note ? ` · ${x.note}` : ""}
                        </span>
                      </div>
                    ))}
                    {!c.sources.length && <span className="muted">{t("No log source.")}</span>}
                    {opt && (
                      <div className="unlock-opt">
                        {t("Unlock:")} <b>{opt.label}</b> – {unlockText(opt)}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="stack-sm">
        <h3>{t("Why it is ranked here")}</h3>
        <ul className="why-list">
          <li>
            {t("Data coverage {p} of {n} components ({pct}); partial ones count half.", {
              p: num(s.points),
              n: s.total,
              pct: pct(s.coverage),
            })}
          </li>
          <li>
            {s.risk
              ? s.estimated
                ? t("Risk level {n}, estimated from the closest L2 use case.", { n: s.risk })
                : t("Risk level {n} from the mapped L2 use case.", { n: s.risk })
              : t("No risk level known; 3 is used.")}
          </li>
          <li>
            {s.boost > 1
              ? t("Driver boost +{n} %: {list}", {
                  n: boostPct(s.boost),
                  list: [...s.drivers.map(driverName), ...s.actors].join(", "),
                })
              : t("No driver of yours is linked.")}
          </li>
          <li>
            {t("Tactics {tactics} · platforms {platforms}", { tactics: s.tactics.join(", "), platforms: s.platforms.join(", ") })}
          </li>
          {s.state === "unproven" && s.failed_rule && fr && (
            <li className="text-poor">
              {t("{code} failed the test {title} on {date}. The data is there, so the gap is in the rule logic, not the logging.", {
                code: s.failed_rule.code,
                title: fr.title,
                date: fmtDate(fr.at),
              })}{" "}
              <Link to={`/verification/tests/${fr.test_id}`}>{t("Open test")}</Link>
            </li>
          )}
          {s.state === "covered" && (
            <li>{t("Covered by {list}.", { list: s.rules.map((r) => r.code).join(", ") })}</li>
          )}
          {s.snooze && (
            <li>
              {s.snooze.exception ? <SnoozePill z={s.snooze} /> : t("Snoozed until {date} by {user} on {at}: {reason}", {
                date: fmtDate(s.snooze.until),
                user: s.snooze.by,
                at: fmtDate(s.snooze.at),
                reason: s.snooze.reason,
              })}
            </li>
          )}
        </ul>
        {!s.l2 && s.closest.length > 0 && (
          <p className="small muted" style={{ margin: 0 }}>
            {t("Not mapped to an L2 use case yet. Closest matches: {list}.", {
              list: s.closest.map((c) => `${c.code} ${c.name}`).join("; "),
            })}
          </p>
        )}
        <div className="row-actions start">
          {s.state === "suggest" && editor && (
            <button type="button" className="btn btn-sm btn-primary" onClick={() => onCreate(s)}>
              {t("Create use case")}
            </button>
          )}
          {s.state === "suggest" && editor && !s.snooze && (
            <button type="button" className="btn btn-sm" onClick={() => onSnooze(s)}>
              {t("Snooze")}
            </button>
          )}
          {s.state === "suggest" && !s.snooze && <NotApplicable id={s.id} />}
          {s.snooze && !s.snooze.exception && editor && (
            <button type="button" className="btn btn-sm" onClick={() => onWake(s)}>
              {t("Wake now")}
            </button>
          )}
          {s.state !== "suggest" && s.rules[0] && (
            <Link className="btn btn-sm" to={`/usecases/l3/${(s.failed_rule ?? s.rules[0]).code}`}>
              {t("Open {code}", { code: (s.failed_rule ?? s.rules[0]).code })}
            </Link>
          )}
          <a className="btn btn-sm" href={attackUrl(s.id)} target="_blank" rel="noreferrer">
            {t("Open on attack.mitre.org")} <span aria-hidden="true">↗</span>
          </a>
          <Link className="btn btn-sm" to={`/attack?t=${encodeURIComponent(s.id)}`}>
            {t("Show in ATT&CK coverage")}
          </Link>
        </div>
      </div>
    </div>
  );
}

function Gaps({
  gaps,
  page,
  editor,
  onCreate,
  onWake,
}: {
  gaps: Suggestion[];
  page: ReturnType<typeof useShowMore<Suggestion>>;
  editor: boolean;
  onCreate: (s: Suggestion) => void;
  onWake: (s: Suggestion) => void;
}) {
  // Which log source change would give the most gap techniques data
  const top = useMemo(() => {
    const agg = new Map<string, { o: UnlockOption; techs: Set<string>; comps: Set<string> }>();
    for (const g of gaps) {
      const names = new Map(g.components.map((c) => [c.id, c.name]));
      for (const u of g.unlock)
        for (const o of u.options) {
          const key = `${o.kind}:${o.log_source_id ?? o.preset}`;
          const e = agg.get(key) ?? { o, techs: new Set(), comps: new Set() };
          e.techs.add(g.id);
          e.comps.add(names.get(u.component) ?? u.component);
          agg.set(key, e);
        }
    }
    return [...agg.values()].sort((a, b) => b.techs.size - a.techs.size).slice(0, 4);
  }, [gaps]);

  if (!gaps.length) return <div className="card empty-flat muted">{t("No coverage gaps for this filter.")}</div>;
  return (
    <>
      {top.length > 0 && (
        <section className="stack-sm">
          <h2 className="h-sm">
            {t("What would unlock the most gaps")}{" "}
            <span className="small muted">{t("· log sources that would deliver missing data components")}</span>
          </h2>
          <div className="unlock-cards">
            {top.map(({ o, techs, comps }) => (
              <div key={`${o.kind}:${o.log_source_id ?? o.preset}`} className="card unlock-card">
                <span className="kpi-label">{o.kind === "new" ? t("New log source") : t("Improve log source")}</span>
                <strong>{o.label}</strong>
                <span>
                  <span className="big-n">{techs.size}</span> <span className="muted small">{t("gap techniques get data")}</span>
                </span>
                <span className="small muted">
                  {[...comps].slice(0, 4).join(", ")}
                  {comps.size > 4 ? " …" : ""}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
      <div className="card table-card">
        <table className="table sg-table">
          <thead>
            <tr>
              <th>{t("Technique")}</th>
              <th>{t("Priority")}</th>
              <th>{t("Data today")}</th>
              <th>{t("Missing or partial components → what unlocks them")}</th>
              <th>{t("Use case category")}</th>
              <th>
                <span className="sr-only">{t("Actions")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {page.shown.map((s) => {
              const miss = s.components.filter((c) => c.level !== "full");
              const unlock = new Map(s.unlock.map((u) => [u.component, u.options]));
              return (
                <tr key={s.id} className={s.snooze ? "row-covered" : undefined}>
                  <td style={{ minWidth: 210 }}>
                    <strong className="strong-500">{s.parent_name ? `${s.parent_name}: ${s.name}` : s.name}</strong>
                    <div className="small muted">
                      <TechId id={s.id} /> · {s.tactics.join(", ")}
                    </div>
                    {s.snooze && (
                      <div style={{ marginTop: 4 }}>
                        <SnoozePill z={s.snooze} />
                      </div>
                    )}
                  </td>
                  <td>
                    <strong>{s.risk_used}</strong>
                    {s.boost > 1 && <span className="boost nowrap"> +{boostPct(s.boost)} %</span>}
                    <div className="small muted">{t("{n} effective", { n: effective(s).toFixed(1) })}</div>
                  </td>
                  <td style={{ minWidth: 120 }}>
                    <Coverage s={s} />
                  </td>
                  <td style={{ minWidth: 320 }}>
                    {!miss.length && (
                      <span className="small text-good">{t("All data components delivered: only the use case is missing.")}</span>
                    )}
                    {miss.map((c) => {
                      const opts = (unlock.get(c.id) ?? []).slice(0, 2);
                      return (
                        <div key={c.id} style={{ marginBottom: 6 }}>
                          <span className={`dc-chip ${c.level}`}>
                            {c.level === "none" ? "✕ " : ""}
                            {c.name}
                          </span>
                          {opts.map((o) => (
                            <div key={`${o.kind}:${o.log_source_id ?? o.preset}`} className="unlock-opt">
                              → <b>{o.label}</b>: {unlockText(o)}
                            </div>
                          ))}
                          {!opts.length && (
                            <div className="unlock-opt muted">
                              →{" "}
                              {c.level === "partial"
                                ? t("partial via {list}; no shipped preset delivers more", {
                                    list: c.sources.map((x) => x.name).join(", "),
                                  })
                                : t("no shipped preset delivers it; add a log source manually")}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </td>
                  <td style={{ minWidth: 160 }}>
                    <L2Cell s={s} />
                  </td>
                  <td className="cell-action">
                    {editor && s.snooze && !s.snooze.exception && (
                      <button type="button" className="btn btn-sm" onClick={() => onWake(s)}>
                        {t("Wake now")}
                      </button>
                    )}
                    {editor && !s.snooze && (
                      <div className="stack-xs">
                        <button
                          type="button"
                          className={"btn btn-sm" + (s.coverage >= 0.5 ? " btn-primary" : "")}
                          onClick={() => onCreate(s)}
                        >
                          {t("Create use case")}
                        </button>
                        <NotApplicable id={s.id} />
                        {s.coverage < 0.5 && (
                          <span className="small muted" style={{ maxWidth: 150 }}>
                            {t("Little data yet: the rule would start without a working log source.")}
                          </span>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <ShowMore {...page} />
      </div>
    </>
  );
}
