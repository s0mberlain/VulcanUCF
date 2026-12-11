import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type TestDetail } from "../../api";
import { ErrorNote, useLoad } from "../ui";
import { Markdown } from "../Markdown";
import { fmtDate } from "../../lib/format";
import { MARK_CLASS, MARK_LABEL, testMark, tacticName } from "../../lib/campaign";
import { fmtTtd } from "../../lib/tests";
import { t } from "../../i18n";
import { Mark } from "./Mark";
import { TestTagsEditor } from "../Tags";

/** The selected test of a campaign: current round, red notes, older rounds, "Start round n". */
export function TestSidePanel({ testId, onChanged }: { testId: number; onChanged: () => void }) {
  const load = useLoad<TestDetail>(() => api.testDetail(testId), [testId]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const d = load.data;
  if (!d) return <aside className="card vc-panel">{load.error ? <ErrorNote error={load.error} /> : <p className="muted">{t("Loading…")}</p>}</aside>;

  const cur = d.rounds[d.rounds.length - 1];
  const older = d.rounds.slice(0, -1).reverse();
  const mark = testMark(d);

  async function startRound() {
    setBusy(true);
    setError(null);
    try {
      await api.openRound(testId);
      await load.reload();
      onChanged();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <aside className="card vc-panel" aria-label={d.title}>
      <h2 className="vc-panel-title">
        <Link to={`/verification/tests/${d.id}`}>{d.title}</Link>
      </h2>
      <p className="small">
        {d.technique ? (
          <>
            <span className="mono">{d.technique}</span> {d.technique_name}
          </>
        ) : (
          <span className="muted">{t("No technique")}</span>
        )}
        {d.tactics.length > 0 && <span className="muted"> · {d.tactics.map(tacticName).join(", ")}</span>}
      </p>
      <TestTagsEditor test={d} onSaved={() => { void load.reload(); onChanged(); }} />
      <ErrorNote error={error} />

      <div className={`vc-round vc-round-${MARK_CLASS[mark]}`}>
        <span className="vc-eyebrow">
          {t("Round {n}", { n: cur.number })} · {t("current")}
        </span>
        <Mark test={d} />
        {cur.detected_by.length > 0 && <span className="small"> · {cur.detected_by.map((x) => x.name).join(", ")}</span>}
        {cur.time_to_detect_seconds !== null && (
          <span className="small muted"> · {t("detected in {t}", { t: fmtTtd(cur.time_to_detect_seconds) })}</span>
        )}
        <p className="small muted">
          {cur.state === "open" && t("Waiting for the red team to execute.")}
          {cur.state === "waiting" && t("Waiting for the blue team to record the result.")}
          {d.closed
            ? t("The test is closed.")
            : cur.state === "done" && t("Nobody's turn. The round is complete. The test can be closed.")}
        </p>
      </div>

      {cur.red_notes && (
        <section>
          <h3 className="vc-eyebrow">{t("Red team notes")}</h3>
          <Markdown text={cur.red_notes} />
        </section>
      )}

      {older.length > 0 && (
        <section>
          <h3 className="vc-eyebrow">{t("Older rounds")}</h3>
          {older.map((r) => (
            <div key={r.number} className="vc-older">
              <span>
                {t("Round {n}", { n: r.number })} · {fmtDate(r.opened_at)}
              </span>
              <span className={`vc-mark vc-mark-${r.outcome ? MARK_CLASS[r.outcome] : "none"}`}>
                <span className="vc-dot" aria-hidden="true" />
                {r.outcome ? MARK_LABEL[r.outcome] : r.blue_hidden ? t("Hidden") : t("Not executable")}
              </span>
            </div>
          ))}
        </section>
      )}

      <div className="row-actions">
        {d.can_open_round && (
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void startRound()}>
            {t("Start round {n}", { n: d.round_count + 1 })}
          </button>
        )}
        <Link className="btn" to={`/verification/tests/${d.id}`}>
          {t("Open test")}
        </Link>
      </div>
    </aside>
  );
}
