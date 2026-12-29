import { useEffect, useRef, useState, type DragEvent, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  api,
  type TestDetail as Detail,
  type RuleHit,
  type TestEndpoint,
  type TestEvent,
  type TestOutcome,
  type TestRound,
  type TestStatus,
} from "../api";
import { useAuth } from "../auth";
import { confirmDialog, ErrorNote, LoadFailed, MultiSelect, useLoad } from "../components/ui";
import { Markdown, MarkdownField } from "../components/Markdown";
import { EndpointList } from "../components/campaign/SourcesTargets";
import { RuleHitList } from "../components/campaign/RuleHitList";
import { RoundStepper } from "../components/campaign/RoundStepper";
import { Mark } from "../components/campaign/Mark";
import { tacticName } from "../lib/campaign";
import { DeleteTestButton, GapList, OutcomePill, TestDialog } from "../components/TestParts";
import { asUtc, fmtDate, fmtSize, fmtTime, refHref } from "../lib/format";
import {
  EXEC_LABEL,
  fmtTtd,
  fromInput,
  OUTCOMES,
  OUTCOME_HINT,
  OUTCOME_LABEL,
  toInput,
} from "../lib/tests";
import { eventText, fieldLabel } from "../lib/tests";
import { TestTagsEditor } from "../components/Tags";
import { locale, t } from "../i18n";
import { PageHelp } from "../components/HelpTip";

/** The header's "Save outcome" button submits the blue form of the latest round. */
const BLUE_FORM = "vc-blue-form";

/**
 * Labels of the outcome control (design E). Outcome names stay English in every language,
 * like OUTCOME_LABEL; "None" is the design's name for "Not detected".
 */
const SEG_LABEL: Record<TestOutcome, string> = {
  blocked: OUTCOME_LABEL.blocked,
  alerted: OUTCOME_LABEL.alerted,
  logged: OUTCOME_LABEL.logged,
  not_detected: "None",
};
const SEG_TONE: Record<TestOutcome, string> = { blocked: "good", alerted: "good", logged: "fair", not_detected: "poor" };
const isGap = (o: TestOutcome | null | "") => o === "logged" || o === "not_detected";
/** "12 Nov": the date of an older round in its folded card. */
const DAY_FMT = new Intl.DateTimeFormat(locale(), { day: "numeric", month: "short" });

/** One test: header, stepper, the latest round in three columns (run, red, blue) and the history. */
export default function TestDetail() {
  const { id } = useParams();
  const tid = Number(id);
  const navigate = useNavigate();
  const { user } = useAuth();
  const load = useLoad<Detail>(() => api.testDetail(tid), [tid]);
  const [d, setD] = useState<Detail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editTest, setEditTest] = useState(false);
  // issue #115: a click on a stepper step opens that side; the counter re-triggers on every click
  const [redSignal, setRedSignal] = useState(0);
  useEffect(() => {
    if (load.data) setD(load.data);
  }, [load.data]);

  /** Run a call that returns the changed test; show an error (a 409 asks for a reload). */
  async function run(call: () => Promise<Detail>): Promise<boolean> {
    setError(null);
    try {
      setD(await call());
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  }

  if (!d)
    return <LoadFailed load={load} notFound={t("Test not found")} back={{ to: "/verification/campaigns", label: t("Back to campaigns") }} />;
  const latest = d.rounds[d.rounds.length - 1];
  const older = d.rounds.slice(0, -1).reverse();
  const tactic = d.tactics[0];
  const editor = user?.role === "admin" || user?.role === "analyst";
  const canLinkRule = d.can_edit_definition && user?.role !== "red_team";
  const blueForm = latest.can_record_blue && !latest.blue_hidden && latest.exec_status === "executed";

  async function newRound() {
    await run(() => api.openRound(tid));
  }
  async function closeTest() {
    if (!(await confirmDialog(t("Close this test? It is locked until an admin or analyst reopens it."), { confirmLabel: t("Close test") }))) return;
    await run(() => api.closeTest(tid));
  }
  async function reopenTest() {
    await run(() => api.reopenTest(tid));
  }
  async function goBack(side: "red" | "blue") {
    const msg =
      side === "red"
        ? t("Hand round {n} back to the red team? The outcome is cleared and the red team records the execution again. Notes and times stay as a draft.", { n: latest.number })
        : t("Hand round {n} back to the blue team? The outcome is cleared and the blue team records it again. Notes and rule hits stay as a draft.", { n: latest.number });
    if (!(await confirmDialog(msg, { confirmLabel: side === "red" ? t("Back to red") : t("Back to blue") }))) return;
    if (await run(() => api.roundBack(tid, latest.number, side))) jumpTo(side);
  }
  function jumpTo(side: "red" | "blue") {
    const el = document.getElementById(side === "red" ? "vc-red-card" : "vc-blue-card");
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
      el.classList.remove("vc-flash");
      void el.offsetWidth; // restart the animation
      el.classList.add("vc-flash");
    }
    if (side === "red") setRedSignal((n) => n + 1);
  }
  async function dropRound(n: number) {
    if (!(await confirmDialog(t("Delete round {n}? It has no entries yet.", { n }), { danger: true, confirmLabel: t("Delete") }))) return;
    await run(() => api.deleteRound(tid, n));
  }

  return (
    <>
      <nav className="crumbs" aria-label={t("Breadcrumb")}>
        {d.campaign_id ? (
          <>
            <Link to="/verification/campaigns">{t("Campaigns")}</Link>
            <span aria-hidden="true">›</span>
            <Link to={`/verification/campaigns/${d.campaign_id}`}>{d.campaign_name ?? t("Campaigns")}</Link>
          </>
        ) : (
          <Link to="/verification/quick-tests">{t("Quick tests")}</Link>
        )}
        {tactic && (
          <>
            <span aria-hidden="true">›</span>
            <span>{tacticName(tactic)}</span>
          </>
        )}
      </nav>
      <header className="page-header vc-test-head">
        <div className="vc-title-row">
          <h1>{d.title}<PageHelp /></h1>
          {d.technique && <span className="chip chip-info mono" title={d.technique_name ?? undefined}>{d.technique}</span>}
          <span className="chip vc-round-chip">{t("Round {n}", { n: latest.number })}</span>
          {d.closed && <span className="chip vc-closed-chip">{t("Closed")}</span>}
        </div>
        <div className="row-actions">
          {d.can_edit_definition && (
            <button type="button" className="btn" onClick={() => setEditTest(true)}>
              {t("Edit test")}
            </button>
          )}
          {d.can_back_to_red && (
            <button type="button" className="btn" onClick={() => void goBack("red")}>
              {t("Back to red")}
            </button>
          )}
          {d.can_back_to_blue && (
            <button type="button" className="btn" onClick={() => void goBack("blue")}>
              {t("Back to blue")}
            </button>
          )}
          {d.can_open_round && (
            <button type="button" className="btn" onClick={() => void newRound()}>
              {t("Start round {n}", { n: latest.number + 1 })}
            </button>
          )}
          {d.can_reopen && (
            <button type="button" className="btn" onClick={() => void reopenTest()}>
              {t("Reopen test")}
            </button>
          )}
          {blueForm && (
            <button type="submit" form={BLUE_FORM} className={"btn" + (d.can_close ? "" : " btn-primary")}>
              {t("Save outcome")}
            </button>
          )}
          {d.can_close && (
            <button type="button" className="btn btn-primary" onClick={() => void closeTest()}>
              {t("Close test")}
            </button>
          )}
          <DeleteTestButton
            test={d}
            onDeleted={() => navigate(d.campaign_id ? `/verification/campaigns/${d.campaign_id}` : "/verification/quick-tests", { replace: true })}
            onError={setError}
          />
        </div>
      </header>
      <TestTagsEditor test={d} onSaved={() => void load.reload()} />
      <ErrorNote error={error ?? load.error} />

      <RoundStepper round={latest} closed={d.closed} closedBy={d.closed_by} onStep={jumpTo} />
      <StatusNote d={d} editor={editor} />

      <div className="vc-test-grid">
        <div className="vc-test-col">
          <RunCard d={d} r={latest} run={run} onDelete={() => void dropRound(latest.number)} />
          {d.expected_detection && (
            <section className="card vc-col-card" aria-labelledby="vc-expected">
              <h3 id="vc-expected" className="vc-eyebrow">{t("Expected detection")}</h3>
              <p className="pre-line vc-text">{d.expected_detection}</p>
            </section>
          )}
          {older.map((r) => (
            <PrevRound key={r.number} d={d} r={r} run={run} onDelete={() => void dropRound(r.number)} onReload={() => void load.reload()} />
          ))}
        </div>
        <div className="vc-test-col">
          <RedCard d={d} r={latest} run={run} openSignal={redSignal} />
          <Evidence d={d} r={latest} side="red" onChanged={() => void load.reload()} />
        </div>
        <div className="vc-test-col">
          <BlueCard d={d} r={latest} run={run} onLinkRule={canLinkRule ? () => setEditTest(true) : undefined} />
          {!latest.blue_hidden && <Evidence d={d} r={latest} side="blue" onChanged={() => void load.reload()} />}
        </div>
      </div>

      <History d={d} run={run} />

      {editTest && (
        <TestDialog test={d} campaignId={d.campaign_id ?? 0} onClose={() => setEditTest(false)} onSaved={() => void load.reload()} />
      )}
    </>
  );
}

/** What the stepper does not say: closed or ready to close, a gap to review, the collaboration mode. */
function StatusNote({ d, editor }: { d: Detail; editor: boolean }) {
  const { user } = useAuth();
  const latest = d.rounds[d.rounds.length - 1];
  const gap = isGap(d.outcome);
  const hint = d.closed
    ? d.closed_by
      ? t("Closed by {user} on {date}. Reopen the test to change it.", { user: d.closed_by, date: fmtTime(d.closed_at) })
      : t("Closed with the campaign.")
    : latest.state !== "done"
      ? null
      : gap
        ? t("The last result is a gap. Run another round once the detection is fixed, or accept the risk for a limited time.")
        : d.outcome
          ? t("The last result verifies the rule.")
          : t("This round is closed without a result.");
  const collab =
    d.collaboration && user?.role !== "red_team"
      ? d.collaboration === "open"
        ? t("Blue team results are visible to the red team")
        : t("Blue team results are hidden from the red team until the campaign is closed")
      : null;
  const ready = d.can_close ? t("Red and blue are done: close the test to lock it, or start another round.") : null;
  if (!hint && !collab && !ready) return null;
  return (
    <>
    <p className="vc-status-note small muted">
      {hint && <span>{hint}</span>}
      {hint && gap && editor && d.open_gaps > 0 && (
        <Link to="/verification/findings">{t("Review finding")}</Link>
      )}
      {ready && <span className="vc-ready">{ready}</span>}
      {collab && <span>{collab}</span>}
    </p>
    {gap && user?.role !== "red_team" && <TestGaps key={`${latest.number}-${latest.state}`} id={d.id} />}
    </>
  );
}

/** The gaps this test leaves (one per rule and scope), each with its exception. */
function TestGaps({ id }: { id: number }) {
  const gaps = useLoad(() => api.testGaps(true), [id]);
  const mine = gaps.data?.filter((g) => g.test_id === id) ?? [];
  if (gaps.error) return <ErrorNote error={gaps.error} onRetry={() => void gaps.reload()} />;
  return mine.length > 0 ? <GapList gaps={mine} /> : null;
}

type Run = (call: () => Promise<Detail>) => Promise<boolean>;

// ------------------------------------------------------------------ latest round: three columns

/** Left column: timeline of the round, sources and targets. */
function RunCard({ d, r, run, onDelete }: { d: Detail; r: TestRound; run: Run; onDelete: () => void }) {
  const red = r.can_record_red;
  const saveEndpoints = (patch: { sources?: TestEndpoint[]; targets?: TestEndpoint[] }) =>
    run(() =>
      api.recordRoundRed(d.id, r.number, {
        exec_status: r.exec_status,
        started_at: r.started_at,
        ended_at: r.ended_at,
        executed_what: r.executed_what,
        red_notes: r.red_notes,
        expected_version: r.red_version,
        ...patch,
      }),
    );
  const duration = r.started_at && r.ended_at ? Math.round((new Date(asUtc(r.ended_at)).getTime() - new Date(asUtc(r.started_at)).getTime()) / 1000) : null;
  return (
    <section className="card vc-col-card" aria-labelledby="vc-run">
      <h3 id="vc-run" className="vc-eyebrow">{t("Run")}</h3>
      <ol className="vc-timeline plain-list">
        {r.started_at && r.exec_status === "executed" ? (
          <li className="vc-tl-red">
            <strong>{t("Attack started")}</strong>
            <span className="small muted">{fmtTime(r.started_at)}</span>
          </li>
        ) : (
          <li className="vc-tl-wait">
            <strong>{r.exec_status === "not_executable" ? t("Not executable") : t("Not started yet")}</strong>
          </li>
        )}
        {r.ended_at && r.exec_status === "executed" && (
          <li className="vc-tl-good">
            <strong>{t("Attack completed")}</strong>
            <span className="small muted">
              {fmtTime(r.ended_at)}
              {duration !== null && ` · ${fmtTtd(duration)}`}
            </span>
          </li>
        )}
        {r.state === "waiting" && (
          <li className="vc-tl-wait">
            <strong className="vc-blue-ink">{t("Waiting for Blue")}</strong>
            <span className="small muted">{t("Time to detect starts here")}</span>
          </li>
        )}
        {r.state === "done" && r.outcome && (
          <li className="vc-tl-blue">
            <strong>{t("Result recorded")}</strong>
            <span className="small muted">{r.detected_at ? fmtTime(r.detected_at) : r.blue_at ? fmtTime(r.blue_at) : ""}</span>
          </li>
        )}
      </ol>
      <hr className="vc-divider" />
      <EndpointList title={t("Sources")} value={r.sources} readOnly={!red} note={false} onChange={(v) => void saveEndpoints({ sources: v })} />
      <EndpointList title={t("Targets")} value={r.targets} readOnly={!red} onChange={(v) => void saveEndpoints({ targets: v })} />
      {r.can_delete && (
        <div className="row-actions start">
          <button type="button" className="btn btn-sm btn-danger" onClick={onDelete}>
            {t("Delete round")}
          </button>
        </div>
      )}
    </section>
  );
}

/** Middle column: what the red team runs, and the execution it records. */
function RedCard({ d, r, run, openSignal }: { d: Detail; r: TestRound; run: Run; openSignal: number }) {
  const [edit, setEdit] = useState(false);
  useEffect(() => {
    if (openSignal && r.can_record_red) setEdit(true);
  }, [openSignal]); // eslint-disable-line react-hooks/exhaustive-deps
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(d.procedure);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard not available: the text stays selectable */
    }
  }
  return (
    <section id="vc-red-card" className="card vc-col-card" aria-label={t("Red team")}>
      <header className="side-head">
        <h2 className="vc-team vc-team-red"><span className="vc-dot" aria-hidden="true" />{t("Red team")}</h2>
        <span className={`pill ${r.exec_status === "executed" ? "pill-good" : "pill-none"}`}>{EXEC_LABEL[r.exec_status]}</span>
      </header>
      {d.description && (
        <section className="vc-sub">
          <h3 className="vc-eyebrow">{t("Description")}</h3>
          <Markdown text={d.description} className="test-description vc-text" />
        </section>
      )}
      <section className="vc-sub">
        <h3 className="vc-eyebrow">{t("Technique & phase")}</h3>
        <div className="chips">
          <span className="chip vc-chip-tech">
            {d.technique ? <span className="mono">{d.technique}</span> : t("No technique")}
            {d.technique_name ? ` ${d.technique_name}` : ""}
          </span>
          {d.tactics.map((x) => (
            <span key={x} className="chip vc-chip-outline">{tacticName(x)}</span>
          ))}
        </div>
      </section>
      {d.procedure && (
        <section className="vc-sub">
          <h3 className="vc-eyebrow">{t("Operator guidance")}</h3>
          <div className="vc-code">
            <div className="vc-code-head">
              <span className="small muted">{t("Procedure")}</span>
              <button type="button" className="vc-copy" onClick={() => void copy()}>
                {copied ? t("Copied") : t("Copy")}
              </button>
            </div>
            <pre className="test-procedure vc-code-body">{d.procedure}</pre>
          </div>
        </section>
      )}
      {d.prerequisites && (
        <dl className="facts">
          {d.prerequisites && (<><dt>{t("Prerequisites and cleanup")}</dt><dd className="pre-line">{d.prerequisites}</dd></>)}
        </dl>
      )}
      <section className="vc-sub">
        <div className="side-head">
          <h3 className="vc-eyebrow">{t("Execution")}</h3>
          {r.can_record_red && !edit && (
            <button type="button" className={"btn btn-sm" + (r.exec_status !== "not_run" ? "" : " btn-primary")} onClick={() => setEdit(true)}>
              {r.exec_status !== "not_run" ? t("Edit") : t("Record execution")}
            </button>
          )}
        </div>
        {edit ? <RedForm d={d} r={r} run={run} onDone={() => setEdit(false)} /> : <RedView r={r} />}
      </section>
    </section>
  );
}

/** Right column: the blue team sets the outcome and the hit per rule right here. */
function BlueCard({ d, r, run, onLinkRule }: { d: Detail; r: TestRound; run: Run; onLinkRule?: () => void }) {
  return (
    <section id="vc-blue-card" className="card vc-col-card" aria-label={t("Blue team")}>
      <header className="side-head">
        <h2 className="vc-team vc-team-blue"><span className="vc-dot" aria-hidden="true" />{t("Blue team")}</h2>
        {r.state === "waiting" && <span className="pill pill-ok">{r.can_record_blue ? t("Your turn") : t("Blue's turn")}</span>}
      </header>
      {r.blue_hidden ? (
        <p className="muted small">{t("Hidden until the campaign is closed.")}</p>
      ) : r.can_record_blue ? (
        <BlueForm key={r.number} d={d} r={r} run={run} formId={BLUE_FORM} onLinkRule={onLinkRule} />
      ) : (
        <>
          <BlueView r={r} />
          <section className="vc-sub">
            <h3 className="vc-eyebrow">{t("Detection rules")}</h3>
            <RuleHitList links={d.links} value={r.rule_hits} readOnly onChange={() => undefined} />
          </section>
        </>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ older rounds

/** An earlier round as a folded card in the left column; open, it stays editable as before. */
function PrevRound({ d, r, run, onDelete, onReload }: { d: Detail; r: TestRound; run: Run; onDelete: () => void; onReload: () => void }) {
  const [editRed, setEditRed] = useState(false);
  const [editBlue, setEditBlue] = useState(false);
  const showMark = !r.blue_hidden || r.state !== "done";
  return (
    <details className="card vc-prev">
      <summary>
        <span className="vc-prev-title">
          {t("Round {n}", { n: r.number })} · <span title={fmtDate(r.opened_at)}>{DAY_FMT.format(new Date(asUtc(r.opened_at)))}</span>
        </span>
        {showMark && <Mark test={{ outcome: r.outcome, status: r.state, exec_status: r.exec_status }} />}
      </summary>
      <div className="vc-prev-body">
        <p className="muted small">{t("opened by {user}", { user: r.opened_by })} · {fmtTime(r.opened_at)}</p>
        <section className="side side-red" aria-label={t("Red team")}>
          <header className="side-head">
            <h4>{t("Red team")}</h4>
            {r.can_record_red && !editRed && (
              <button type="button" className={"btn btn-sm" + (r.red_by ? "" : " btn-primary")} onClick={() => setEditRed(true)}>
                {r.red_by ? t("Edit") : t("Record execution")}
              </button>
            )}
          </header>
          {editRed ? <RedForm d={d} r={r} run={run} onDone={() => setEditRed(false)} /> : <RedView r={r} />}
          <Evidence d={d} r={r} side="red" onChanged={onReload} compact />
        </section>
        <section className="side side-blue" aria-label={t("Blue team")}>
          <header className="side-head">
            <h4>{t("Blue team")}</h4>
            {r.can_record_blue && !editBlue && !r.blue_hidden && (
              <button type="button" className={"btn btn-sm" + (r.blue_by ? "" : " btn-primary")} onClick={() => setEditBlue(true)}>
                {r.blue_by ? t("Edit") : t("Record result")}
              </button>
            )}
          </header>
          {r.blue_hidden ? (
            <p className="muted small">{t("Hidden until the campaign is closed.")}</p>
          ) : editBlue ? (
            <BlueForm r={r} d={d} run={run} onDone={() => setEditBlue(false)} />
          ) : (
            <BlueView r={r} />
          )}
          {!r.blue_hidden && <Evidence d={d} r={r} side="blue" onChanged={onReload} compact />}
        </section>
        {r.can_delete && (
          <div className="row-actions start">
            <button type="button" className="btn btn-sm btn-danger" onClick={onDelete}>
              {t("Delete round")}
            </button>
          </div>
        )}
      </div>
    </details>
  );
}

// ------------------------------------------------------------------ views and forms

function RedView({ r }: { r: TestRound }) {
  if (r.exec_status === "not_run") return <p className="muted small">{t("Not run yet.")}</p>;
  return (
    <dl className="facts">
      <dt>{t("Execution")}</dt>
      <dd>{EXEC_LABEL[r.exec_status]}</dd>
      {r.started_at && (<><dt>{t("Started")}</dt><dd>{fmtTime(r.started_at)}</dd></>)}
      {r.ended_at && (<><dt>{t("Ended")}</dt><dd>{fmtTime(r.ended_at)}</dd></>)}
      {r.executed_what && (<><dt>{t("What was executed")}</dt><dd className="pre-line">{r.executed_what}</dd></>)}
      {r.red_notes && (<><dt>{t("Red team notes")}</dt><dd><Markdown text={r.red_notes} /></dd></>)}
      {r.red_by && (<><dt>{t("Recorded by")}</dt><dd>{r.red_by}{r.red_at ? ` · ${fmtTime(r.red_at)}` : ""}</dd></>)}
    </dl>
  );
}

function BlueView({ r }: { r: TestRound }) {
  if (!r.outcome && !r.blue_notes) return <p className="muted small">{r.exec_status === "executed" ? t("Waiting for the blue team.") : t("No result yet.")}</p>;
  return (
    <dl className="facts">
      <dt>{t("Result")}</dt>
      <dd><OutcomePill outcome={r.outcome} /></dd>
      {r.detected_at && (<><dt>{t("Detected at")}</dt><dd>{fmtTime(r.detected_at)}</dd></>)}
      {r.time_to_detect_seconds !== null && (<><dt>{t("Time to detect")}</dt><dd>{fmtTtd(r.time_to_detect_seconds)}</dd></>)}
      {r.detected_by.length > 0 && (
        <>
          <dt>{t("Detected by")}</dt>
          <dd className="chip-row">
            {r.detected_by.map((x) =>
              x.item_id ? (
                <Link key={x.name} className="chip chip-neutral" to={refHref("detection_technology", x.name)}>{x.name}</Link>
              ) : (
                <span key={x.name} className="chip chip-neutral" title={t("Removed from the reference list")}>{x.name}</span>
              ),
            )}
          </dd>
        </>
      )}
      {r.blue_notes && (<><dt>{t("Blue team notes")}</dt><dd><Markdown text={r.blue_notes} /></dd></>)}
      {r.blue_by && (<><dt>{t("Recorded by")}</dt><dd>{r.blue_by}{r.blue_at ? ` · ${fmtTime(r.blue_at)}` : ""}</dd></>)}
    </dl>
  );
}

function RedForm({ d, r, run, onDone }: { d: Detail; r: TestRound; run: Run; onDone: () => void }) {
  const [status, setStatus] = useState<TestStatus>(r.exec_status === "not_run" ? "executed" : r.exec_status);
  const [start, setStart] = useState(toInput(r.started_at) || toInput(new Date().toISOString()));
  const [end, setEnd] = useState(toInput(r.ended_at));
  const [what, setWhat] = useState(r.executed_what);
  const [notes, setNotes] = useState(r.red_notes);
  const [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    const ok = await run(() =>
      api.recordRoundRed(d.id, r.number, {
        exec_status: status,
        started_at: status === "executed" ? fromInput(start) : null,
        ended_at: status === "executed" ? fromInput(end) : null,
        executed_what: what,
        red_notes: notes,
        expected_version: r.red_version,
      }),
    );
    setBusy(false);
    if (ok) onDone();
  }
  return (
    <form className="stack-sm" onSubmit={submit}>
      <div className="form-grid two">
        <label className="field">
          {t("Execution")}
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value as TestStatus)}>
            {(["executed", "not_executable"] as TestStatus[]).map((s) => <option key={s} value={s}>{EXEC_LABEL[s]}</option>)}
          </select>
        </label>
        {status === "executed" && (
          <>
            <label className="field">
              {t("Started")} *
              <input className="input" type="datetime-local" required value={start} onChange={(e) => setStart(e.target.value)} />
            </label>
            <label className="field">
              {t("Ended")}
              <input className="input" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
            </label>
          </>
        )}
      </div>
      <label className="field">
        {t("What was executed")}
        <textarea className="input textarea" rows={3} maxLength={10000} value={what} onChange={(e) => setWhat(e.target.value)} />
      </label>
      <MarkdownField label={t("Red team notes")} value={notes} onChange={setNotes} maxLength={10000} />
      <div className="row-actions">
        <button type="button" className="btn btn-sm" onClick={onDone}>{t("Cancel")}</button>
        <button type="submit" className="btn btn-sm btn-primary" disabled={busy}>{t("Save")}</button>
      </div>
    </form>
  );
}

/**
 * The blue side of a round. With `formId` it is the always-open form of the latest round,
 * submitted by the header's "Save outcome" button; without, it has its own Cancel / Save.
 */
function BlueForm({
  d,
  r,
  run,
  onDone,
  formId,
  onLinkRule,
}: {
  d: Detail;
  r: TestRound;
  run: Run;
  onDone?: () => void;
  formId?: string;
  onLinkRule?: () => void;
}) {
  const refs = useLoad(() => api.refs("detection_technology"), []);
  const [outcome, setOutcome] = useState<TestOutcome | "">(r.outcome ?? "");
  const [at, setAt] = useState(toInput(r.detected_at));
  const [by, setBy] = useState<string[]>(r.detected_by.map((x) => x.name));
  const [notes, setNotes] = useState(r.blue_notes ?? "");
  const [hits, setHits] = useState<Record<string, RuleHit>>(r.rule_hits);
  const [busy, setBusy] = useState(false);
  const executed = r.exec_status === "executed";
  const na = r.exec_status === "not_executable";
  const names = new Set((refs.data ?? []).map((x) => x.name));
  // an entry that is no longer in the list stays selectable so it is not dropped by accident
  const options = [...(refs.data ?? []).map((x) => ({ value: x.name, label: x.name })), ...by.filter((n) => !names.has(n)).map((n) => ({ value: n, label: n }))];
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || !executed) return;
    setBusy(true);
    const ok = await run(() =>
      api.recordRoundBlue(d.id, r.number, {
        outcome: outcome || null,
        detected_at: outcome === "blocked" || outcome === "alerted" ? fromInput(at) : null,
        detected_by: by,
        rule_hits: hits,
        blue_notes: notes,
        expected_version: r.blue_version,
      }),
    );
    setBusy(false);
    if (ok) onDone?.();
  }
  return (
    <form id={formId} className="stack-sm vc-blue-form" onSubmit={submit}>
      <section className="vc-sub">
        <h3 className="vc-eyebrow" id={`outcome-${r.number}`}>{t("Outcome")}</h3>
        <div className="segmented vc-outcome" role="radiogroup" aria-labelledby={`outcome-${r.number}`}>
          {OUTCOMES.map((o) => (
            <label key={o} className={"segment" + (outcome === o ? ` is-on vc-seg-${SEG_TONE[o]}` : "") + (executed ? "" : " is-disabled")} title={OUTCOME_HINT[o]}>
              <input type="radio" name={`outcome-${r.number}`} checked={outcome === o} disabled={!executed} onChange={() => setOutcome(o)} />
              {SEG_LABEL[o]}
            </label>
          ))}
          <label className={"segment is-disabled" + (na ? " is-on vc-seg-none" : "")} title={t("Set by the red team: the test could not be executed.")}>
            <input type="radio" name={`outcome-${r.number}`} checked={na} disabled readOnly />
            N/A
          </label>
        </div>
        {na ? (
          <p className="small muted">{t("The red team marked this round as not executable. No outcome is needed.")}</p>
        ) : !executed ? (
          <p className="small muted">{t("A result needs an executed round. The red team records the execution first.")}</p>
        ) : outcome && isGap(outcome) ? (
          <p className="small vc-gap-hint">{t("{outcome} creates an entry under Detection gaps.", { outcome: SEG_LABEL[outcome] })}</p>
        ) : outcome ? (
          <p className="small muted">{OUTCOME_HINT[outcome]}</p>
        ) : null}
      </section>
      {(outcome === "blocked" || outcome === "alerted") && (
        <label className="field">
          {t("Detected at")}
          <input className="input" type="datetime-local" value={at} onChange={(e) => setAt(e.target.value)} />
        </label>
      )}
      {(outcome === "blocked" || outcome === "alerted" || by.length > 0) && (
        <MultiSelect
          label={t("Detected by")}
          hint={t("Detection technologies from the reference list.")}
          options={options}
          value={by}
          onChange={setBy}
          onCreate={async (name) => {
            const item = await api.createRef("detection_technology", { name, description: "" });
            await refs.reload();
            return item.name;
          }}
        />
      )}
      <MarkdownField label={t("Notes")} value={notes} onChange={setNotes} maxLength={10000} />
      {(d.links.length > 0 || onLinkRule) && (
        <section className="vc-sub">
          <h3 className="vc-eyebrow">{t("Detection rules")}</h3>
          <RuleHitList links={d.links} value={hits} onChange={setHits} />
          {onLinkRule && (
            <div>
              <button type="button" className="vc-link-add" onClick={onLinkRule}>+ {t("Link rule")}</button>
            </div>
          )}
        </section>
      )}
      {!formId && (
        <div className="row-actions">
          <button type="button" className="btn btn-sm" onClick={onDone}>{t("Cancel")}</button>
          <button type="submit" className="btn btn-sm btn-primary" disabled={busy || !executed}>{t("Save")}</button>
        </div>
      )}
    </form>
  );
}

// ------------------------------------------------------------------ evidence

const ACCEPT = ".pdf,.png,.jpg,.jpeg,.vsd,.vsdx,.dia,.excalidraw,.tm7";
const fileKind = (name: string) => (name.includes(".") ? name.split(".").pop()!.slice(0, 4).toUpperCase() : "FILE");

/**
 * Files of one side of a round. As a card (latest round) with a drop zone and typed rows;
 * `compact` keeps the plain list with an "Attach file" button inside a folded older round.
 */
function Evidence({ d, r, side, onChanged, compact = false }: { d: Detail; r: TestRound; side: "red" | "blue"; onChanged: () => void; compact?: boolean }) {
  const { user } = useAuth();
  const file = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // the server files an upload under the uploader's side: red for red-team accounts, else blue
  const red = user?.role === "red_team";
  const mine = side === "red" ? r.can_record_red && red : r.can_record_blue && !red;
  const items = r.attachments.filter((a) => a.side === side);
  if (!items.length && !mine) return null;
  async function upload(list: FileList | File[]) {
    setBusy(true);
    setError(null);
    try {
      for (const f of Array.from(list)) await api.uploadTestAttachment(d.id, f, r.number);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
      onChanged();
    }
  }
  async function remove(id: number) {
    try {
      await api.deleteTestAttachment(id);
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    }
  }
  function drop(e: DragEvent) {
    e.preventDefault();
    setOver(false);
    if (mine && !busy && e.dataTransfer.files.length) void upload(e.dataTransfer.files);
  }
  const input = (
    <input
      ref={file}
      type="file"
      hidden
      multiple
      accept={ACCEPT}
      onChange={(e) => {
        if (e.target.files?.length) void upload(e.target.files);
        e.target.value = "";
      }}
    />
  );

  if (compact) {
    return (
      <div className="stack-sm">
        <ErrorNote error={error} />
        {items.length > 0 && (
          <ul className="plain-list test-files">
            {items.map((a) => (
              <li key={a.id}>
                <a href={api.testAttachmentUrl(a.id, !a.viewable)} target="_blank" rel="noopener noreferrer">{a.filename}</a>{" "}
                <span className="muted small">· {fmtSize(a.size)} · {a.uploaded_by}</span>
                {a.uploaded_by === user?.username && mine && (
                  <button type="button" className="link-btn small" style={{ marginLeft: 8 }} onClick={() => void remove(a.id)}>{t("Remove")}</button>
                )}
              </li>
            ))}
          </ul>
        )}
        {mine && (
          <>
            {input}
            <div className="row-actions start">
              <button type="button" className="btn btn-sm" disabled={busy} onClick={() => file.current?.click()}>{t("Attach file")}</button>
            </div>
          </>
        )}
      </div>
    );
  }

  return (
    <section className="card vc-col-card vc-evidence" aria-label={`${t("Evidence")} · ${side === "red" ? t("Red team") : t("Blue team")}`}>
      <header className="side-head">
        <h3 className="vc-eyebrow">{t("Evidence")}</h3>
        <span className="small muted">{items.length === 1 ? t("1 file") : t("{n} files", { n: items.length })}</span>
      </header>
      <ErrorNote error={error} />
      {mine && (
        <div
          className={"vc-drop" + (over ? " is-over" : "")}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={drop}
        >
          {input}
          <button type="button" className="vc-drop-btn" disabled={busy} onClick={() => file.current?.click()}>
            <strong>{busy ? t("Uploading…") : t("Drop files here or browse")}</strong>
            <span className="small muted">{t("PDF, images (PNG, JPG) and diagram files · up to 20 MB")}</span>
          </button>
        </div>
      )}
      {items.length > 0 && (
        <ul className="plain-list vc-files">
          {items.map((a) => {
            const kind = fileKind(a.filename);
            return (
              <li key={a.id} className="vc-file">
                <span className={`vc-file-badge vc-file-${kind.toLowerCase()}`} aria-hidden="true">{kind}</span>
                <a href={api.testAttachmentUrl(a.id, !a.viewable)} target="_blank" rel="noopener noreferrer" title={`${a.uploaded_by} · ${fmtTime(a.uploaded_at)}`}>
                  {a.filename}
                </a>
                <span className="small muted vc-file-size">{fmtSize(a.size)}</span>
                {a.uploaded_by === user?.username && mine ? (
                  <button type="button" className="chip-x" aria-label={t("Remove {name}", { name: a.filename })} onClick={() => void remove(a.id)}>×</button>
                ) : (
                  <span />
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

// ------------------------------------------------------------------ history

function History({ d, run }: { d: Detail; run: Run }) {
  const [text, setText] = useState("");
  const [round, setRound] = useState<number | "">("");
  const [busy, setBusy] = useState(false);
  const [more, setMore] = useState<TestEvent[]>([]);
  const [hasMore, setHasMore] = useState(d.events_more);
  const events = [...more, ...d.events];
  async function send(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    const ok = await run(() => api.addComment(d.id, text, round === "" ? null : round));
    setBusy(false);
    if (ok) setText("");
  }
  async function older() {
    const first = events[0];
    if (!first) return;
    const page = await api.testEvents(d.id, first.id);
    setMore([...page, ...more]);
    if (page.length === 0) setHasMore(false);
  }
  async function remove(id: number) {
    if (!(await confirmDialog(t("Remove this comment? The history keeps a note that it was removed."), { danger: true, confirmLabel: t("Remove") }))) return;
    await run(() => api.removeComment(d.id, id));
  }
  return (
    <section className="card stack-sm" aria-labelledby="historyh">
      <h2 id="historyh">{t("History")}</h2>
      {hasMore && (
        <button type="button" className="link-btn" onClick={() => void older()}>{t("Show older entries")}</button>
      )}
      {events.length === 0 && <p className="muted small">{t("No entries yet.")}</p>}
      <ol className="timeline">
        {events.map((e) => (
          <li key={e.id} className={`tl-item tl-${e.side} tl-${e.kind === "comment" ? "comment" : "system"}`}>
            <div className="tl-meta small muted">
              <strong className="tl-author">{e.author}</strong>
              {e.side !== "system" && <span className={`pill ${e.side === "red" ? "pill-poor" : "pill-ok"}`}>{e.side === "red" ? t("Red team") : t("Blue team")}</span>}
              <span>{fmtTime(e.at)}</span>
              {e.round_number !== null && <span>· {t("Round {n}", { n: e.round_number })}</span>}
              {e.can_remove && (
                <button type="button" className="link-btn small" onClick={() => void remove(e.id)}>{t("Remove")}</button>
              )}
            </div>
            {e.kind === "comment" ? (
              e.removed ? (
                <p className="muted small">{t("Comment removed by {user}", { user: e.removed_by ?? "" })}</p>
              ) : (
                <Markdown text={e.text} className="tl-text" />
              )
            ) : (
              <>
                <p className="small tl-sys">{eventText(e)}</p>
                {e.kind === "definition_changed" && <OldDefinition data={e.data} />}
              </>
            )}
          </li>
        ))}
      </ol>
      {d.can_comment ? (
        <form className="stack-sm" onSubmit={send}>
          <MarkdownField label={t("Comment")} value={text} onChange={setText} maxLength={10000} />
          <div className="row-actions">
            <select className="input" aria-label={t("Round")} style={{ width: "auto" }} value={round} onChange={(e) => setRound(e.target.value === "" ? "" : Number(e.target.value))}>
              <option value="">{t("No round")}</option>
              {d.rounds.map((r) => <option key={r.number} value={r.number}>{t("Round {n}", { n: r.number })}</option>)}
            </select>
            <button type="submit" className="btn btn-primary" disabled={busy || !text.trim()}>{t("Add comment")}</button>
          </div>
        </form>
      ) : (
        <p className="muted small">
          {d.closed_at ? t("The test is closed. Reopen it to add comments.") : t("Comments can be added while the campaign is running.")}
        </p>
      )}
    </section>
  );
}

/** Issue #115: what a changed definition said before, folded under its history entry. */
function OldDefinition({ data }: { data: Record<string, unknown> }) {
  const old = (data.old ?? {}) as Record<string, string>;
  const fields = ((data.fields as string[] | undefined) ?? []).filter((f) => f in old);
  if (fields.length === 0) return null;
  return (
    <details className="vc-def-old small">
      <summary>{t("Show the previous version")}</summary>
      <dl className="facts">
        {fields.flatMap((f) => [
          <dt key={`${f}-k`}>{fieldLabel(f)}</dt>,
          <dd key={`${f}-v`} className="pre-line">{old[f] || <span className="muted">{t("(empty)")}</span>}</dd>,
        ])}
      </dl>
    </details>
  );
}
