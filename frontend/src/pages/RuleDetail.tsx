import { useEffect, useRef, useState, type FormEvent } from "react";
import { flushSync } from "react-dom";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, ApiError, type L3, type RefItem, type RefKind } from "../api";
import { useAuth } from "../auth";
import ConfigPanel from "../components/ConfigPanel";
import LifecyclePanel from "../components/LifecyclePanel";
import { TasksPanel } from "../components/Tasks";
import { loadLogSourceMap, logSourceWarning } from "../lib/logSources";
import { DriverBlock } from "../components/Drivers";
import { MarkdownField } from "../components/Markdown";
import OutputPanel from "../components/OutputPanel";
import {
  Chips,
  confirmDialog,
  DraftRestoreBanner,
  ErrorNote,
  LoadFailed,
  MultiSelect,
  StatusPill,
  useDraftBackup,
  useLoad,
  useUnsavedGuard,
  DateInput,
} from "../components/ui";
import { fmtDate, num, pct, refHref } from "../lib/format";
import { renderRuleName, ruleNameValues } from "../lib/ruleName";
import { VerifiedCell, VerifyDialog } from "./UseCases";
import { RuleTestsSection } from "../components/RuleTests";
import { MoreMenu } from "../components/MoreMenu";
import { t } from "../i18n";
import { ExceptionMark, useLiveExceptions } from "../components/Exceptions";
import { HelpTip, PageHelp, WithHelp } from "../components/HelpTip";

type Metric = "effectiveness" | "implementation" | "coverage";
const METRICS: { key: Metric; label: string }[] = [
  { key: "effectiveness", label: t("Effectiveness") },
  { key: "implementation", label: t("Implementation") },
  { key: "coverage", label: t("Coverage") },
];

interface Form {
  name: string;
  description: string;
  effectiveness: number | null;
  implementation: number | null;
  coverage: number | null;
  log_sources: string[];
  detection_technologies: string[];
  scopes: string[];
  attack: string;
  siem: string;
  onboarded_at: string;
  interval: string;
  risk: string;
  target: string;
  comments: string;
}

const ATTACK_ID = /^T\d{4}(\.\d{3})?$/;

/** ATT&CK IDs from the text field: separated by ",", ";" or spaces, e.g. "T1003,T1059.001" (#87). */
export function parseAttackIds(text: string): { ids: string[]; invalid: string[] } {
  const tokens = text
    .split(/[\s,;]+/)
    .map((x) => x.trim().toUpperCase())
    .filter(Boolean);
  const ids = [...new Set(tokens.filter((x) => ATTACK_ID.test(x)))];
  return { ids, invalid: tokens.filter((x) => !ATTACK_ID.test(x)) };
}

function toForm(r: L3): Form {
  return {
    name: r.name,
    description: r.description,
    effectiveness: r.effectiveness,
    implementation: r.implementation,
    coverage: r.coverage,
    log_sources: r.log_sources,
    detection_technologies: r.detection_technologies,
    scopes: r.scopes,
    attack: r.attack_techniques.join(", "),
    siem: (r.siem_rule_ids ?? []).join("; "),
    onboarded_at: r.onboarded_at ?? "",
    interval: r.verification_interval_days?.toString() ?? "",
    risk: r.risk_level?.toString() ?? "",
    target: r.target_implementation === null ? "" : String(Math.round(r.target_implementation * 100)),
    comments: r.comments,
  };
}

/** Grows a one-line textarea to fit its text (browsers without CSS field-sizing). */
/**
 * Under a field whose value can come from elsewhere (settings, the L2 use case, the risk level):
 * says what applies, as real text rather than a grey placeholder, and offers to go back to it.
 */
function InheritNote({
  id,
  own,
  value,
  source,
  onReset,
  editor,
}: {
  id: string;
  own: boolean;
  value: string | null;
  source: string;
  onReset: () => void;
  editor: boolean;
}) {
  if (!own)
    return (
      <span id={id} className="small muted inherit-note">
        {value === null ? t("Inherited from {source}", { source }) : t("Inherited: {value} from {source}", { value, source })}
      </span>
    );
  return (
    <span id={id} className="small muted inherit-note">
      {t("Set on this rule; replaces the value from {source}.", { source })}{" "}
      {editor && (
        <button type="button" className="link-btn" onClick={onReset}>
          {t("Use inherited")}
        </button>
      )}
    </span>
  );
}

function fitHeight(el: HTMLTextAreaElement | null) {
  if (!el) return;
  el.style.height = "auto";
  el.style.height = `${el.scrollHeight + 2}px`;
}

export default function RuleDetail() {
  const { code = "" } = useParams();
  const { can } = useAuth();
  const live = useLiveExceptions();
  const editor = can("admin", "analyst");
  const navigate = useNavigate();

  const rule = useLoad(() => api.l3(code), [code]);
  const history = useLoad(() => api.verifications("l3", code), [code]);
  const lists = useLoad(async () => {
    const [log, tech, scope] = await Promise.all([
      api.refs("log_source"),
      api.refs("detection_technology"),
      api.refs("scope"),
    ]);
    return { log, tech, scope };
  });
  const nameFormat = useLoad(() => api.ruleNameSettings());
  // the interval every rule uses unless it sets its own (shown under "Verify every")
  const defaultDays = useLoad(() => api.scores().then((s) => s.kpis.default_verification_days));
  // status of the rule's log sources (issue #75): overdue or failed checks are flagged
  const lsStatus = useLoad(loadLogSourceMap);
  const [copied, setCopied] = useState(false);

  const [form, setForm] = useState<Form | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  // what the rule looked like before the last autosave, for "Undo"; kept until the next edit or another page
  const [undoTo, setUndoTo] = useState<Form | null>(null);
  const [restored, setRestored] = useState(false);
  const undoing = useRef(false); // the next save is the undo itself: it offers no undo of its own

  // The form follows the server data, except while it has unsaved edits: changing the status,
  // ticking the checklist or verifying reloads the rule and must not throw those edits away.
  const base = useRef<string | null>(null);
  useEffect(() => {
    if (!rule.data) return;
    const next = toForm(rule.data);
    // read the ref now: the updater runs on the next render, after base.current is set below.
    // Reading it there made a save never take over the stored values, so a value the server
    // normalises ("T1,T2" -> "T1, T2", trimmed name) stayed "unsaved" forever (issues #77, #87).
    const prev = base.current;
    setForm((f) => (f && prev !== null && JSON.stringify(f) !== prev ? f : next));
    base.current = JSON.stringify(next);
  }, [rule.data]);
  useEffect(() => {
    base.current = null; // another rule: start from its data
    setUndoTo(null);
    setRestored(false);
  }, [code]);

  const isDirty = !!form && !!rule.data && JSON.stringify(form) !== JSON.stringify(toForm(rule.data));
  // Every field saves by itself: shortly after the last change, or at once when focus leaves a field.
  // A form that cannot be saved (empty name, bad ATT&CK ID) waits until it is fixed.
  const canSave = !!form && form.name.trim() !== "" && parseAttackIds(form.attack).invalid.length === 0;
  const saveRef = useRef<() => void>(() => {});
  const busyRef = useRef(false);
  const failedFor = useRef<string | null>(null); // the form that last failed: no retry until it changes
  useEffect(() => {
    if (!editor || !isDirty || !canSave || busy || JSON.stringify(form) === failedFor.current) return;
    const id = window.setTimeout(() => saveRef.current(), 800);
    return () => window.clearTimeout(id);
  }, [form, isDirty, canSave, busy, editor]);
  // the configuration editor has its own unsaved text; one guard covers both (one router blocker)
  const [configDirty, setConfigDirty] = useState(false);
  useUnsavedGuard(isDirty || configDirty);
  const backup = useDraftBackup(`vulcan-draft:l3:${code}`, form, isDirty, rule.data?.updated_at ?? null);

  if (rule.error || !rule.data || !form)
    return <LoadFailed load={rule} notFound={t("Rule not found")} back={{ to: "/usecases", label: t("Back to use cases") }} />;
  const r = rule.data;
  const set = (patch: Partial<Form>) => {
    setUndoTo(null);
    setRestored(false);
    setError(null);
    setForm((f) => (f ? { ...f, ...patch } : f));
  };

  const e = form.effectiveness,
    i = form.implementation,
    c = form.coverage;
  const assessed = e !== null && i !== null && c !== null;
  const weight = assessed ? e * i * c : null;
  const potential = assessed ? e - weight! : null;
  const dirty = isDirty;
  const attackInvalid = parseAttackIds(form.attack).invalid;
  const discard = () => {
    setForm(toForm(r));
    setError(null);
    failedFor.current = null;
    undoing.current = false;
    backup.clear();
  };

  async function save() {
    if (!form || busyRef.current || !isDirty || !canSave) return;
    const attack = parseAttackIds(form.attack);
    const sent = form;
    const before = toForm(r);
    busyRef.current = true;
    setBusy(true);
    setError(null);
    try {
      const updated = await api.updateL3(code, {
        name: form.name,
        description: form.description,
        effectiveness: form.effectiveness,
        implementation: form.implementation,
        coverage: form.coverage,
        log_sources: form.log_sources,
        detection_technologies: form.detection_technologies,
        scopes: form.scopes,
        attack_techniques: attack.ids,
        siem_rule_ids: form.siem
          .split(/[;\n]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        onboarded_at: form.onboarded_at || null,
        verification_interval_days: form.interval ? Number(form.interval) : null,
        risk_level: form.risk ? Number(form.risk) : null,
        target_implementation: form.target === "" ? null : Number(form.target) / 100,
        comments: form.comments,
        expected_updated_at: r.updated_at,
      });
      // take over what the server stored, unless the form changed while saving: then keep those edits
      base.current = JSON.stringify(sent);
      failedFor.current = null;
      backup.clear();
      rule.setData(updated);
      if (undoing.current) {
        undoing.current = false;
        setUndoTo(null);
        setRestored(true);
      } else {
        setUndoTo(before);
        setRestored(false);
      }
    } catch (err) {
      failedFor.current = JSON.stringify(sent);
      setUndoTo(null);
      setError((err as Error).message);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }
  saveRef.current = () => void save();
  const flush = () => {
    if (dirty && canSave) saveRef.current();
  };
  const undo = () => {
    if (!undoTo) return;
    undoing.current = true;
    setForm(undoTo);
    setUndoTo(null);
  };
  // one line in the header says where the edits stand
  const saveStatus = error ? (
    <span className="save-status is-error" role="status">
      {t("Not saved")}
      {" · "}
      <button type="button" className="link-btn" onClick={discard}>
        {t("Discard changes")}
      </button>
    </span>
  ) : dirty && !canSave ? (
    <span className="save-status is-error" role="status">
      {t("Not saved: fix the marked field")}
      {" · "}
      <button type="button" className="link-btn" onClick={discard}>
        {t("Discard changes")}
      </button>
    </span>
  ) : dirty || busy ? (
    <span className="save-status" role="status">
      {t("Saving…")}
    </span>
  ) : undoTo ? (
    <span className="save-status is-saved" role="status">
      {t("Saved")}
      {" · "}
      <button type="button" className="link-btn" onClick={undo}>
        {t("Undo")}
      </button>
    </span>
  ) : restored ? (
    <span className="save-status is-saved" role="status">
      {t("Restored the previous values")}
    </span>
  ) : (
    <span className="save-status is-saved" role="status">
      {t("All changes saved")}
    </span>
  );

  async function remove() {
    const ok = await confirmDialog(
      t(
        "Delete rule {code}? Its verifications, status changes, output metrics and configuration history are deleted with it. This cannot be undone.",
        { code },
      ),
      { title: t("Delete rule"), confirmLabel: t("Delete"), danger: true },
    );
    if (!ok) return;
    try {
      try {
        await api.deleteL3(code);
      } catch (err) {
        const systems = err instanceof ApiError && err.status === 409 ? (err.data as { systems?: string[] })?.systems : null;
        if (!systems?.length) throw err;
        const sure = await confirmDialog(
          t("{code} is linked to {n} systems through their interviews. Deleting it removes these links, and their coverage changes.", {
            code,
            n: systems.length,
          }),
          {
            title: t("Rule is linked to systems"),
            confirmLabel: t("Delete and remove links"),
            danger: true,
            body: (
              <ul className="confirm-list">
                {systems.map((x) => (
                  <li key={x}>{x}</li>
                ))}
              </ul>
            ),
          },
        );
        if (!sure) return;
        await api.deleteL3(code, true);
      }
      flushSync(() => setForm(toForm(r))); // nothing left to save: no "unsaved changes" question
      navigate(`/usecases?l2=${r.l2_code}`);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const siemName = nameFormat.data
    ? renderRuleName(nameFormat.data.format, ruleNameValues({ ...r, name: form.name }, nameFormat.data.variables))
    : null;
  const opts = (items: RefItem[] | undefined) => (items ?? []).map((x) => ({ value: x.name, label: x.name }));
  // new reference list entries can be added right from the dropdown (issue #26)
  const addRef = (kind: RefKind) => async (name: string) => {
    const item = await api.createRef(kind, { name, description: "" });
    await lists.reload();
    return item.name;
  };

  return (
    <>
      <form
        className="stack-lg"
        onSubmit={(ev: FormEvent) => {
          ev.preventDefault();
          flush();
        }}
        onBlur={flush}
      >
        <nav aria-label={t("Breadcrumb")} className="crumbs">
          <Link to="/usecases">{t("Use cases")}</Link>
          <span aria-hidden="true">/</span>
          <Link to={`/usecases?l1=${r.l1_code}`}>{r.l1_code}</Link>
          <span aria-hidden="true">/</span>
          <Link to={`/usecases?l2=${r.l2_code}`}>{r.l2_code}</Link>
          <span aria-hidden="true">/</span>
          <span>{r.code}</span>
        </nav>
        {backup.offer && (
          <DraftRestoreBanner
            at={backup.offer.at}
            onRestore={() => {
              setForm(backup.offer!.value);
              backup.dismiss();
            }}
            onDiscard={backup.clear}
          />
        )}

        <header className="page-header">
          <div className="stack-sm">
            {r.attack_techniques.length > 0 && (
              <div className="chips">
                {r.attack_techniques.map((tt) => (
                  <span key={tt} className="chip chip-neutral">
                    {t("ATT&CK")} {tt}
                  </span>
                ))}
              </div>
            )}
            {editor ? (
              <div className="title-edit">
                <label className="sr-only" htmlFor="rule-name">
                  {t("Rule name")}
                </label>
                {/* a textarea so long rule names wrap instead of being cut off; Enter still saves */}
                <textarea
                  id="rule-name"
                  className="title-input"
                  rows={1}
                  ref={fitHeight}
                  value={form.name}
                  required
                  aria-invalid={form.name.trim() === ""}
                  onChange={(ev) => {
                    set({ name: ev.target.value.replace(/\s*\n\s*/g, " ") });
                    fitHeight(ev.currentTarget);
                  }}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter") {
                      ev.preventDefault();
                      ev.currentTarget.form?.requestSubmit();
                    }
                  }}
                />
                <PageHelp />
              </div>
            ) : (
              <h1>{r.name}<PageHelp /></h1>
            )}
            {siemName !== null && (
              // the name to use in the SIEM, built from the format in the settings (issue #29)
              <div className="siem-name small">
                <span className="muted">{t("SIEM name")}</span>
                <code className="mono" data-testid="siem-name">
                  {siemName}
                </code>
                {/* copying is one click next to the name, for every role (issue #158) */}
                <button
                  type="button"
                  className="copy-btn"
                  title={t("Copy SIEM name")}
                  aria-label={t("Copy SIEM name")}
                  onClick={() =>
                    void navigator.clipboard?.writeText(siemName).then(() => {
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1500);
                    })
                  }
                >
                  <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.5">
                    <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
                    <path d="M10.5 3.5v-.5a1.5 1.5 0 0 0-1.5-1.5H4A1.5 1.5 0 0 0 2.5 3v5A1.5 1.5 0 0 0 4 9.5h.5" />
                  </svg>
                </button>
                {copied && (
                  <span className="saved-tick" role="status">
                    {t("Copied")}
                  </span>
                )}
              </div>
            )}
          </div>
        </header>
        {/* the facts that answer "is this rule healthy, what's next" stay in view while the page scrolls */}
        <div className="rule-summary" role="region" aria-label={t("Rule summary")}>
          <StatusPill status={r.lifecycle_status} />
          <span className="rule-fact">
            <WithHelp k="weight"><span className="muted">{t("Weight")}</span></WithHelp> <strong className="tabular">{num(weight)}</strong>
          </span>
          <span className="rule-fact">
            <span className="muted">{t("Next check")}</span> <strong className="tabular">{fmtDate(r.verification_due)}</strong>
            {r.issues_at ? (
              <span className="badge-gap">{t("Issues found")}</span>
            ) : !r.last_verified_at ? (
              <span className="pill pill-warn pill-mark">{t("Never verified")}</span>
            ) : r.verification_overdue ? (
              <span className="pill pill-warn pill-mark">{t("Overdue")}</span>
            ) : null}
          </span>
          {editor && (
            <span className="rule-summary-actions">
              {saveStatus}
              <button type="button" className="btn btn-primary" onClick={() => setVerifying(true)}>
                {t("Record check")}
              </button>
              <MoreMenu
                items={[
                  can("admin") && { label: t("Delete rule"), onClick: () => void remove(), danger: true },
                ]}
              />
            </span>
          )}
        </div>
        {!editor && <p className="form-notice">{t("Read-only: your role cannot change rules.")}</p>}
        <ErrorNote error={error} />

        {editor &&
          (() => {
            // a short to-do for a new rule, until it is mapped, scored and checked once
            const steps = [
              !r.attack_techniques.length && t("Map it to an ATT&CK technique."),
              !r.log_sources.length && t("Add the log sources it reads."),
              METRICS.some((m) => r[m.key] === null) && t("Set the three metrics, so it counts in the scores."),
              !r.last_verified_at && t("Record a first check once it detects in the SIEM."),
            ].filter((x): x is string => !!x);
            return (
              steps.length > 0 && (
                <section className="card stack-sm next-steps" aria-labelledby="ns-h">
                  <h2 id="ns-h">{t("Next steps")}</h2>
                  <ol className="small">
                    {steps.map((x) => (
                      <li key={x}>{x}</li>
                    ))}
                  </ol>
                </section>
              )
            );
          })()}

        {/* one sheet divided by seams, not a stack of separate boxes */}
        <div className="split sheet">
          <div className="split-side stack-lg">
            <section className="card stack" aria-labelledby="mh">
              <h2 id="mh">{t("Metrics")}</h2>
              {METRICS.map((m) => {
                const v = form[m.key];
                return (
                  <div key={m.key} className="slider">
                    <div className="slider-head">
                      <span className="help-lbl">
                        <label htmlFor={m.key}>{m.label}</label>
                        <HelpTip k={m.key} />
                      </span>
                      <span className="strong">{v === null ? t("not set") : `${Math.round(v * 100)} %`}</span>
                    </div>
                    <input
                      id={m.key}
                      type="range"
                      min={0}
                      max={100}
                      step={5}
                      disabled={!editor}
                      value={v === null ? 0 : Math.round(v * 100)}
                      className={`m-${m.key}${v === null ? " unset" : ""}`}
                      onChange={(ev) => set({ [m.key]: Number(ev.target.value) / 100 } as Partial<Form>)}
                    />
                    {/* the explanation is in the (i); only the way to unset the value stays here */}
                    {editor && v !== null && (
                      <span className="small muted">
                        <button
                          type="button"
                          className="link-btn"
                          onClick={() => set({ [m.key]: null } as Partial<Form>)}
                        >
                          {t("Clear")}
                        </button>
                      </span>
                    )}
                  </div>
                );
              })}
              <div className="metric-results">
                <div>
                  {/* the formula is in the (i), so the label stays on one line */}
                  <span className="small muted">
                    <WithHelp k="weight">{t("Weight")}</WithHelp>
                  </span>
                  <span className="big">{num(weight)}</span>
                </div>
                <div>
                  <span className="small muted">
                    <WithHelp k="potential">{t("Potential")}</WithHelp>
                  </span>
                  <span className="big">{num(potential)}</span>
                </div>
              </div>
              {r.effective_target !== null && (
                <p className="small target-line">
                  {t("Target implementation")} {pct(r.effective_target)}
                  {r.implementation_gap ? (
                    <>
                      <span className="text-err">
                        {" "}
                        · {pct(r.implementation_gap)} {t("to go")}
                      </span>{" "}
                      {r.implementation === null && editor ? (
                        <span className="muted">{t("Set the implementation first to be able to accept the risk.")}</span>
                      ) : (
                        <ExceptionMark kind="rule" id={r.id} list={live} />
                      )}
                    </>
                  ) : (
                    <span className="text-ok"> {t("· reached")}</span>
                  )}
                  {r.priority !== null && (
                    <span className="muted">
                      {" "}
                      {t("· priority")} {num(r.priority)}
                      <HelpTip k="priority" />
                    </span>
                  )}
                </p>
              )}
              {!assessed && <p className="small muted">{t("Set all three metrics to score the rule.")}</p>}
              {assessed && !["operational", "maintenance"].includes(r.lifecycle_status) && (
                <p className="small muted">{t("Only operational and maintenance rules count towards the scores.")}</p>
              )}
            </section>

            <section className="card stack-sm" aria-labelledby="drh">
              <div className="section-head">
                <h2 id="drh">{t("Drivers")}</h2>
                <Link to={`/usecases?l2=${r.l2_code}`} className="small">
                  {t("Inherited from {code}", { code: r.l2_code })}
                </Link>
              </div>
              <DriverBlock business={r.business_drivers} compliance={r.compliance_drivers} />
            </section>

            <section className="card stack" aria-labelledby="vh">
              <div className="section-head">
                <h2 id="vh">{t("Verification")}</h2>
                <VerifiedCell rule={r} />
              </div>
              <p className="small muted" style={{ margin: 0 }}>
                {t("Next due")} {fmtDate(r.verification_due)}
                {r.verification_interval_days
                  ? ` · ${t("every {n} days", { n: r.verification_interval_days })}`
                  : t(" · default interval")}
                {r.last_verified_by && ` · ${t("last by {user}", { user: r.last_verified_by })}`}
              </p>
              {r.issues_at && (
                <p className="form-error" role="status">
                  {t("The last check on {date} found issues. It does not count as verified until a check is OK.", {
                    date: fmtDate(r.issues_at),
                  })}
                </p>
              )}
              <ErrorNote error={history.error} />
              {history.data && !history.data.length && <p className="muted small">{t("No verifications recorded.")}</p>}
              <ul className="history">
                {history.data?.map((v) => (
                  <li key={v.id}>
                    <span className={v.result === "ok" ? "pill pill-ok" : "badge-gap"}>
                      {v.result === "ok" ? "OK" : t("Issues found")}
                    </span>
                    <span className="stack-xs">
                      <span className="strong-500">
                        {fmtDate(v.verified_at)} · {v.username}
                      </span>
                      {v.note && <span className="ink-2">{v.note}</span>}
                      {v.test_id && (
                        <Link to={`/verification/tests/${v.test_id}`} className="small">
                          {t("from test")}
                        </Link>
                      )}
                    </span>
                  </li>
                ))}
              </ul>
            </section>

            <LifecyclePanel level="l3" code={code} onChanged={() => void rule.reload()} />
            <TasksPanel level="l3" code={code} />
          </div>

          <div className="split-wide stack-lg">
            <RuleTestsSection code={code} onChanged={() => void history.reload()} />

            <section className="card stack" aria-labelledby="dh">
              <h2 id="dh">{t("Details")}</h2>
              <h3 className="h-sm form-sub">{t("Dates, risk and identifiers")}</h3>
              <div className="form-grid">
                <label className="field">
                  {t("Onboarded on")}
                  <DateInput
                    className="input"

                    disabled={!editor}
                    value={form.onboarded_at}
                    onChange={(ev) => set({ onboarded_at: ev.target.value })}
                  />
                </label>
                <label className="field">
                  {t("Verify every (days)")}
                  <input
                    className="input"
                    type="number"
                    min={1}
                    max={3650}
                    disabled={!editor}
                    value={form.interval}
                    aria-describedby="inh-interval"
                    onChange={(ev) => set({ interval: ev.target.value })}
                  />
                  <InheritNote
                    id="inh-interval"
                    own={form.interval !== ""}
                    value={defaultDays.data == null ? null : t("{n} days", { n: defaultDays.data })}
                    source={t("the settings")}
                    editor={editor}
                    onReset={() => set({ interval: "" })}
                  />
                </label>
                <label className="field">
                  <WithHelp k="risk_level">{t("Risk level")}</WithHelp>
                  <select
                    className="input"
                    disabled={!editor}
                    value={form.risk}
                    aria-describedby="inh-risk"
                    onChange={(ev) => set({ risk: ev.target.value })}
                  >
                    <option value="">{t("Inherited")}</option>
                    {[1, 2, 3, 4, 5].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                  {r.risk_source === "system" ? (
                    <span id="inh-risk" className="small muted inherit-note">
                      {t("Used: {risk}, raised by system {name}", { risk: r.effective_risk, name: r.risk_system ?? "" })}
                    </span>
                  ) : (
                    <InheritNote
                      id="inh-risk"
                      own={form.risk !== ""}
                      value={
                        form.risk === "" && r.effective_risk != null
                          ? String(r.effective_risk)
                          : form.risk === ""
                            ? t("not set")
                            : null
                      }
                      source={t("the L2 use case")}
                      editor={editor}
                      onReset={() => set({ risk: "" })}
                    />
                  )}
                </label>
                <label className="field">
                  <WithHelp k="target">{t("Target implementation (%)")}</WithHelp>
                  <input
                    className="input"
                    type="number"
                    min={0}
                    max={100}
                    disabled={!editor}
                    value={form.target}
                    aria-describedby="inh-target"
                    onChange={(ev) => set({ target: ev.target.value })}
                  />
                  <InheritNote
                    id="inh-target"
                    own={form.target !== ""}
                    value={
                      form.target === "" && r.target_source && r.target_source !== "rule"
                        ? `${Math.round((r.effective_target ?? 0) * 100)} %`
                        : form.target === ""
                          ? t("not set")
                          : null
                    }
                    source={r.target_source === "risk" ? t("the risk level") : t("the L2 use case")}
                    editor={editor}
                    onReset={() => set({ target: "" })}
                  />
                </label>
                <label className="field">
                  {t("ATT&CK techniques")}
                  <input
                    className={"input mono" + (attackInvalid.length ? " is-invalid" : "")}
                    placeholder="T1003, T1059.001"
                    disabled={!editor}
                    value={form.attack}
                    aria-invalid={attackInvalid.length > 0}
                    aria-describedby={attackInvalid.length ? "rule-attack-error" : undefined}
                    onChange={(ev) => set({ attack: ev.target.value })}
                  />
                  {attackInvalid.length > 0 && (
                    <span id="rule-attack-error" className="field-error">
                      {t("Not an ATT&CK technique ID: {ids}. Use IDs like T1059 or T1059.001, separated by , or ;", {
                        ids: attackInvalid.join(", "),
                      })}
                    </span>
                  )}
                </label>
                <label className="field">
                  {t("SIEM rule IDs")}
                  <input
                    className="input mono"
                    placeholder={t("IDs, separated by ;")}
                    title={t("Links this rule to the SIEM rule inventory and alert counts (Integrations page)")}
                    disabled={!editor}
                    value={form.siem}
                    onChange={(ev) => set({ siem: ev.target.value })}
                  />
                </label>
              </div>
              <h3 className="h-sm form-sub">{t("What the rule reads and covers")}</h3>
              <div className="form-grid">
                <MultiSelect
                  label={t("Log sources")}
                  options={opts(lists.data?.log)}
                  value={form.log_sources}
                  disabled={!editor}
                  onChange={(v) => set({ log_sources: v })}
                  onCreate={addRef("log_source")}
                />
                <MultiSelect
                  label={t("Detection technologies")}
                  options={opts(lists.data?.tech)}
                  value={form.detection_technologies}
                  disabled={!editor}
                  onChange={(v) => set({ detection_technologies: v })}
                  onCreate={addRef("detection_technology")}
                />
                <MultiSelect
                  label={t("Scopes")}
                  options={opts(lists.data?.scope)}
                  value={form.scopes}
                  disabled={!editor}
                  onChange={(v) => set({ scopes: v })}
                  onCreate={addRef("scope")}
                />
              </div>
              {(() => {
                const flagged = r.log_sources.filter((n) => logSourceWarning(lsStatus.data?.get(n)));
                return (
                  flagged.length > 0 && (
                    <div className="note-box ls-warning" role="status">
                      <strong>{t("Log source checks need attention")}</strong>
                      <ul className="plain-list small">
                        {flagged.map((n) => (
                          <li key={n}>
                            <strong>{n}</strong>: {logSourceWarning(lsStatus.data?.get(n))}
                          </li>
                        ))}
                      </ul>
                      <Link to="/verification/due?tab=log-sources" className="small">
                        {t("Open log source checks")}
                      </Link>
                    </div>
                  )
                );
              })()}
              {(r.log_sources.length > 0 || r.detection_technologies.length > 0 || r.scopes.length > 0) && (
                <details className="kpi-more ref-links">
                  <summary>{t("Rules that share an entry")}</summary>
                  <div className="form-grid">
                    {(
                      [
                        ["log_source", r.log_sources, lists.data?.log],
                        ["detection_technology", r.detection_technologies, lists.data?.tech],
                        ["scope", r.scopes, lists.data?.scope],
                      ] as const
                    ).map(([kind, names, items]) => (
                      <div key={kind} className="small">
                        {names.length > 0 && (
                          <>
                            <span className="muted">{t("Show rules with:")} </span>
                            <Chips
                              items={[...names]}
                              href={(n) => refHref(kind, n)}
                              warn={kind === "log_source" ? (n) => logSourceWarning(lsStatus.data?.get(n)) : undefined}
                              title={(n) => {
                                const used = items?.find((i) => i.name === n)?.used_by?.length;
                                return used === undefined
                                  ? t("Show all rules that use {name}", { name: n })
                                  : t("{n} L3 rules use {name}", { n: used, name: n });
                              }}
                            />
                          </>
                        )}
                      </div>
                    ))}
                  </div>
                </details>
              )}
              <h3 className="h-sm form-sub">{t("Notes")}</h3>
              <MarkdownField
                label={t("Description")}
                readOnly={!editor}
                value={form.description}
                onChange={(v) => set({ description: v })}
              />
              <MarkdownField
                label={t("Comments")}
                readOnly={!editor}
                value={form.comments}
                onChange={(v) => set({ comments: v })}
              />
              <p className="small muted" style={{ margin: 0 }}>
                {t("Last changed")} {fmtDate(r.updated_at)}
              </p>
            </section>

            <OutputPanel code={code} editor={editor} />

            <ConfigPanel level="l3" code={code} editor={editor} onDirtyChange={setConfigDirty} />
          </div>
        </div>
      </form>

      {verifying && (
        <VerifyDialog
          level="l3"
          code={code}
          onClose={() => setVerifying(false)}
          onSaved={() => {
            void rule.reload();
            void history.reload();
          }}
        />
      )}
    </>
  );
}
