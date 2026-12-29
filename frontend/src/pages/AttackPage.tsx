import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, type AttackCoverage, type AttackTech, type RemapResult } from "../api";
import { useAuth } from "../auth";
import { ErrorNote, Modal, useLoad } from "../components/ui";
import Suggestions from "../components/Suggestions";
import { NewL3Dialog, type L3Prefill } from "../components/NewRuleDialog";
import { attackUrl } from "../lib/attack";
import { pct } from "../lib/format";
import { t } from "../i18n";
import { ExceptionBadge, findException, useLiveExceptions } from "../components/Exceptions";
import { HelpTip, PageHelp } from "../components/HelpTip";

/** Single-hue sequential ramp for the best rule weight of a technique. */
const RAMP = [
  { min: 0, label: t("under 20 %") },
  { min: 0.2, label: "20–40 %" },
  { min: 0.4, label: "40–60 %" },
  { min: 0.6, label: "60–80 %" },
  { min: 0.8, label: t("80 % and more") },
];

function level(tt: AttackTech): string {
  if (!tt.rules.length) return "none";
  if (tt.best === null) return "unscored";
  let i = 0;
  RAMP.forEach((r, k) => {
    if (tt.best! >= r.min) i = k;
  });
  return `w${i}`;
}

type Tab = "matrix" | "suggestions" | "gaps";
const TABS: [Tab, string][] = [
  ["matrix", t("Matrix")],
  ["suggestions", t("Suggestions")],
  ["gaps", t("Coverage gaps")],
];

/** Plan › ATT&CK coverage: the matrix, the use case suggestions and the coverage gaps (?tab=). */
/** Marks a sideways-scrolling box with the sides that hide more content, for a fade at that edge. */
function markEdges(el: HTMLElement) {
  el.classList.toggle("more-left", el.scrollLeft > 2);
  el.classList.toggle("more-right", el.scrollLeft + el.clientWidth < el.scrollWidth - 2);
}

export default function AttackPage() {
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab");
  const tab: Tab = asked === "suggestions" || asked === "gaps" ? asked : "matrix";
  /** Switch tab; the log source filter (?ls=) only applies to the suggestion tabs. */
  const setTab = (next: Tab) => {
    const p = new URLSearchParams(params);
    if (next === "matrix") p.delete("tab");
    else p.set("tab", next);
    p.delete("t");
    if (next === "matrix") p.delete("ls");
    setParams(p, { replace: true });
  };
  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("ATT&CK coverage")}<PageHelp /></h1>
          <div className="subtitle">
            {t("Which ATT&CK techniques your rules detect, and which ones to tackle next.")}
          </div>
        </div>
      </header>
      <div role="tablist" aria-label={t("View")} className="tabs">
        {TABS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={tab === k}
            className={"tab" + (tab === k ? " active" : "")}
            onClick={() => setTab(k)}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === "matrix" ? <AttackMatrix /> : <SuggestionsTab mode={tab === "gaps" ? "gaps" : "suggestions"} onMode={(m) => setTab(m)} />}
    </>
  );
}

/** Suggestions and coverage gaps, with the new rule form they open. */
function SuggestionsTab({ mode, onMode }: { mode: "suggestions" | "gaps"; onMode: (m: "suggestions" | "gaps") => void }) {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [prefill, setPrefill] = useState<L3Prefill | null>(null);
  const data = useLoad(async () => {
    const [l2s, drivers, sources] = await Promise.all([api.l2s(), api.drivers(), api.compliance()]);
    return { l2s, drivers, sources };
  });
  const setLs = (id: number | null) => {
    const p = new URLSearchParams(params);
    if (id) p.set("ls", String(id));
    else p.delete("ls");
    setParams(p, { replace: true });
  };
  return (
    <>
      <ErrorNote error={data.error} />
      {data.data && (
        <Suggestions
          l2s={data.data.l2s}
          drivers={data.data.drivers}
          sources={data.data.sources}
          logSource={Number(params.get("ls")) || null}
          onLogSource={setLs}
          editor={can("admin", "analyst")}
          mode={mode}
          onMode={onMode}
          onCreate={setPrefill}
        />
      )}
      {prefill && (
        <NewL3Dialog prefill={prefill} onClose={() => setPrefill(null)} onCreated={(code) => navigate(`/usecases/l3/${code}`)} />
      )}
    </>
  );
}

function AttackMatrix() {
  // the matrix shows a fade on the side where more tactics are hidden
  const edges = useCallback((el: HTMLDivElement | null) => {
    if (!el) return;
    markEdges(el);
    new ResizeObserver(() => markEdges(el)).observe(el);
  }, []);
  const { can } = useAuth();
  const live = useLiveExceptions();
  const cov = useLoad<AttackCoverage>(() => api.attackCoverage());
  const [sel, setSel] = useState<AttackTech | null>(null);
  const [onlyCovered, setOnlyCovered] = useState(false);
  const [q, setQ] = useState("");
  const [remapOpen, setRemapOpen] = useState(false);
  const c = cov.data;
  const [params] = useSearchParams();
  const wanted = params.get("t");

  // ?t=T1003.001 (from the Suggestions view) selects that technique and scrolls to it.
  useEffect(() => {
    if (!c || !wanted) return;
    for (const tac of c.tactics)
      for (const x of tac.techniques) {
        const hit = x.id === wanted ? x : x.subs.find((s) => s.id === wanted);
        if (!hit) continue;
        setSel(hit);
        requestAnimationFrame(() =>
          document.querySelector(`[data-tech="${x.id}"]`)?.scrollIntoView({ block: "nearest", inline: "center" }),
        );
        return;
      }
  }, [c, wanted]);

  const query = q.trim().toLowerCase();
  const match = (tt: AttackTech) =>
    (!onlyCovered || tt.rules.length > 0) &&
    (!query ||
      tt.id.toLowerCase().includes(query) ||
      tt.name.toLowerCase().includes(query) ||
      tt.rules.some((r) => r.code.toLowerCase().includes(query)));

  const outdatedRules = useMemo(() => new Set(c?.outdated.map((o) => o.code)).size, [c]);
  const replaceable = c?.outdated.filter((o) => o.status === "revoked").length ?? 0;
  const uncovered = c?.tactics.filter((tt) => !tt.covered) ?? [];

  return (
    <>
      <div className="tab-toolbar">
        <span className="small muted grow">
          {t("MITRE ATT&CK Enterprise")} {c ? t("(data {v})", { v: c.version }) : ""}{" "}
          {t("· colour = best weight of an operational rule for the technique")}
        </span>
        <a className="btn btn-sm" href="/api/attack/navigator.json" download>
          {t("Download Navigator layer")}
        </a>
      </div>
      <ErrorNote error={cov.error} />

      {c && c.outdated.length > 0 && (
        <div className="notice-bar notice-compact" role="status">
          <div>
            <strong>
              {c.outdated.length === outdatedRules
                ? t("{n} rules use an outdated technique ID.", { n: outdatedRules })
                : t("{rules} rules use {ids} outdated technique IDs.", { rules: outdatedRules, ids: c.outdated.length })}
            </strong>{" "}
            <span className="small">
            {replaceable > 0
              ? t(
                  "{n} were replaced by newer techniques in ATT&CK and can be updated automatically; they count under their replacement here.",
                  { n: replaceable },
                )
              : t("They have no successor in ATT&CK; edit the rules to map them to current techniques.")}
            </span>
          </div>
          {can("admin") && replaceable > 0 ? (
            <button type="button" className="btn btn-dark" onClick={() => setRemapOpen(true)}>
              {t("Review update")}
            </button>
          ) : (
            replaceable > 0 && <span className="small muted">{t("An admin can update them.")}</span>
          )}
        </div>
      )}

      {/* the four figures as one line with seams: the matrix, the page's point, starts higher */}
      <dl className="kpi-strip" aria-label={t("Summary")}>
        <div>
          <dt>{t("Techniques with a rule")}</dt>
          <dd>
            <strong>{c ? c.techniques_with_rules : "–"}</strong>
            {c && <span>{t("{p} of {n} techniques", { p: pct(c.techniques_with_rules / c.techniques_total), n: c.techniques_total })}</span>}
          </dd>
        </div>
        <div>
          <dt title={t("Operational or maintenance, all metrics set")}>{t("With a scored rule")}</dt>
          <dd>
            <strong>{c ? c.techniques_scored : "–"}</strong>
          </dd>
        </div>
        <div>
          <dt>{t("Rules mapped to ATT&CK")}</dt>
          <dd>
            <strong>{c ? c.rules_mapped : "–"}</strong>
            {c && <span>{t("of {n} active rules", { n: c.rules_total })}</span>}
          </dd>
        </div>
        <div>
          <dt>{t("Tactics without coverage")}</dt>
          <dd>
            <strong>{c ? uncovered.length : "–"}</strong>
            {c && (
              <span className="kpi-strip-list" title={uncovered.map((tt) => tt.name).join(", ")}>
                {uncovered.map((tt) => tt.name).join(", ") || t("Every tactic has at least one rule")}
              </span>
            )}
          </dd>
        </div>
      </dl>

      <div className="split">
        <section className="card attack-card split-main" aria-label={t("Coverage matrix")}>
          <div className="filters">
            <input
              className="input input-sm"
              type="search"
              placeholder={t("Find technique or rule")}
              aria-label={t("Find technique or rule")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            {!sel && <span className="small muted">{t("Pick a technique to see its rules.")}</span>}
            <label className="check small">
              <input type="checkbox" checked={onlyCovered} onChange={(e) => setOnlyCovered(e.target.checked)} />
              {t("Only techniques with rules")}
            </label>
            <span className="grow" />
            <div className="legend attack-legend" aria-label={t("Legend")}>
              <span>
                <i className="tt-none" />
                {t("No rule")}
              </span>
              <span>
                <i className="tt-unscored" />
                {t("Rule, not scored")}
              </span>
              <span>
                <span className="tech-count">2</span>
                {t("Number of rules")}
              </span>
              <span className="ramp">
                {t("Weight")}
                <HelpTip k="attack_weight" />
                {RAMP.map((r, i) => (
                  <i key={r.min} className={`tt-w${i}`} title={r.label} />
                ))}
                <span className="small muted">0 → 100 %</span>
              </span>
            </div>
          </div>
          <div className="attack-matrix" ref={edges} onScroll={(e) => markEdges(e.currentTarget)}>
            {c?.tactics.map((tt) => {
              const techs = tt.techniques.filter((x) => match(x) || x.subs.some(match));
              return (
                <div key={tt.id} className="tactic">
                  <div className="tactic-head" title={tt.id}>
                    <span>{tt.name}</span>
                    <span className="small muted">
                      {tt.covered} {t("of")} {tt.total} {t("covered")}
                    </span>
                    <div className="bar">
                      <div className="d1" style={{ width: `${tt.total ? (tt.covered / tt.total) * 100 : 0}%` }} />
                    </div>
                  </div>
                  {techs.map((x) => (
                    <button
                      type="button"
                      key={x.id}
                      data-tech={x.id}
                      className={`tech tt-${level(x)}` + (sel?.id === x.id || sel?.id.startsWith(`${x.id}.`) ? " sel" : "")}
                      onClick={() => setSel(x)}
                      title={`${x.id} ${x.name}${x.rules.length ? ` · ${t("{n} rule(s)", { n: x.rules.length })}` : ""}`}
                    >
                      <span className="tech-name">{x.name}</span>
                      {findException(live, "technique", x.id)?.accepted && <span className="tech-na">{t("Not applicable")}</span>}
                      <TechNumbers tt={x} />
                    </button>
                  ))}
                  {!techs.length && <span className="small muted tech-empty">{t("No match")}</span>}
                </div>
              );
            })}
          </div>
        </section>

        {/* the detail panel takes room only once a technique is picked, so the matrix gets the full width */}
        {sel && (
          <aside className="card split-side stack attack-detail" aria-live="polite">
            <button type="button" className="icon-btn attack-detail-close" aria-label={t("Close")} onClick={() => setSel(null)}>
              ×
            </button>
            <TechDetail tt={sel} onPick={setSel} />
          </aside>
        )}
      </div>

      {remapOpen && (
        <RemapDialog
          onClose={() => setRemapOpen(false)}
          onDone={() => {
            setSel(null);
            void cov.reload();
          }}
        />
      )}
    </>
  );
}

/** Number of rules on the technique and, for a parent, sub-techniques with a rule (#32). */
function TechNumbers({ tt }: { tt: AttackTech }) {
  const subsCovered = tt.subs.filter((s) => s.rules.length > 0).length;
  return (
    <>
      {tt.subs.length > 0 && (
        <span className="tech-subs" title={t("{n} of {total} sub-techniques have a rule", { n: subsCovered, total: tt.subs.length })}>
          {subsCovered}/{tt.subs.length}
        </span>
      )}
      {tt.rules.length > 0 && (
        <span className="tech-count" title={t("{n} rule(s)", { n: tt.rules.length })}>
          {tt.rules.length}
        </span>
      )}
    </>
  );
}

function TechDetail({ tt, onPick }: { tt: AttackTech; onPick: (tt: AttackTech) => void }) {
  const url = attackUrl(tt.id);
  const ex = findException(useLiveExceptions(), "technique", tt.id);
  return (
    <>
      <div className="stack-xs">
        <span className="mono small muted">{tt.id}</span>
        <h2>{tt.name}</h2>
        <a className="small" href={url} target="_blank" rel="noreferrer">
          {t("Open on attack.mitre.org")}
        </a>
        {ex && (
          <span>
            <ExceptionBadge e={ex} />
          </span>
        )}
      </div>
      <dl className="facts">
        <dt>{t("Best weight")}</dt>
        <dd>{tt.rules.length ? pct(tt.best) : t("No rule")}</dd>
        <dt>{t("Rules")}</dt>
        <dd>{tt.rules.length}</dd>
      </dl>
      {tt.rules.length > 0 && (
        <ul className="link-list attack-rules">
          {tt.rules.map((r) => (
            <li key={r.code}>
              <Link className="rule-link" to={`/usecases/l3/${r.code}`}>
                <span className="mono small muted">{r.code}</span>
                <span>{r.name}</span>
              </Link>
              <span className="small muted nowrap">
                {r.weight === null ? t("not scored") : pct(r.weight)}
                {!r.direct && t(" · via sub-technique")}
              </span>
            </li>
          ))}
        </ul>
      )}
      {tt.subs.length > 0 && (
        <div className="stack-sm">
          <h3 className="h-sm">{t("Sub-techniques")}</h3>
          <div className="sub-grid">
            {tt.subs.map((s) => (
              <button
                type="button"
                key={s.id}
                className={`tech tt-${level(s)}`}
                onClick={() => onPick(s)}
                title={`${s.id} ${s.name}`}
              >
                <span className="mono tech-id">
                  {s.id} {s.rules.length > 0 && <span className="tech-count">{s.rules.length}</span>}
                </span>
                <span className="tech-name">{s.name}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </>
  );
}

function RemapDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const preview = useLoad<RemapResult>(() => api.remapPreview());
  const [result, setResult] = useState<RemapResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const p = result ?? preview.data;

  async function apply() {
    setBusy(true);
    try {
      setResult(await api.remapApply());
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t("Update technique IDs")} open onClose={onClose} wide>
      <div className="stack">
        <ErrorNote error={preview.error ?? error} />
        {p && (
          <p className="ink-2" style={{ margin: 0 }}>
            {result
              ? t("Done: {ids} IDs replaced in {rules} rules. The change is in the audit log.", {
                  ids: p.ids_replaced,
                  rules: p.rules,
                })
              : t(
                  "{ids} IDs in {rules} rules will be replaced by their successor in ATT&CK {version}. Deprecated IDs without a successor stay as they are.",
                  { ids: p.ids_replaced, rules: p.rules, version: p.version },
                )}
          </p>
        )}
        <div className="remap-list">
          <table className="table table-plain">
            <thead>
              <tr>
                <th>{t("Rule")}</th>
                <th>{t("Before")}</th>
                <th>{t("After")}</th>
              </tr>
            </thead>
            <tbody>
              {p?.changes.map((ch) => (
                <tr key={ch.code}>
                  <td>
                    <span className="mono small">{ch.code}</span> <span className="small muted">{ch.name}</span>
                  </td>
                  <td className="mono small">
                    {ch.before.map((id) => (
                      <span key={id} className={ch.after.includes(id) ? "" : "strike"}>
                        {id}{" "}
                      </span>
                    ))}
                  </td>
                  <td className="mono small">{ch.after.join(" ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="row-actions">
          <button type="button" className="btn" onClick={onClose}>
            {result ? t("Close") : t("Cancel")}
          </button>
          {!result && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !p || !p.ids_replaced}
              onClick={() => void apply()}
            >
              {t("Update")} {p?.ids_replaced ?? ""} {t("IDs")}
            </button>
          )}
        </div>
      </div>
    </Modal>
  );
}
