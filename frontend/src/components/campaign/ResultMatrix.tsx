import { Link } from "react-router-dom";
import type { TestCaseOut } from "../../api";
import { MARK_CLASS, MARK_LABEL, matrixColumns, testMark, type TestMark } from "../../lib/campaign";
import { t } from "../../i18n";

const LEGEND: TestMark[] = ["blocked", "alerted", "logged", "not_detected", "blue_turn", "red_turn"];

/** One column per ATT&CK tactic of the campaign's tests; a tile per test, coloured by its result. */
export function ResultMatrix({ tests, showRules = true }: { tests: TestCaseOut[]; showRules?: boolean }) {
  const cols = matrixColumns(tests);
  return (
    <div className="stack-sm">
      <div className="vc-legend" aria-label={t("Colour = current result")}>
        <span className="muted">{t("Colour = current result")}</span>
        {LEGEND.map((m) => (
          <span key={m} className={`vc-mark vc-mark-${MARK_CLASS[m]}`}>
            <span className="vc-dot" aria-hidden="true" />
            {MARK_LABEL[m]}
          </span>
        ))}
        {showRules && <span className="vc-warn">⚠ {t("marks tests without a rule")}</span>}
      </div>
      {!cols.length && <p className="muted">{t("No tests yet.")}</p>}
      <div className="vc-matrix">
        {cols.map((c) => (
          <section key={c.tactic} className="vc-col" aria-label={c.name}>
            <header>
              <strong>{c.name}</strong>
              <span className="muted">{c.tests.length}</span>
            </header>
            {c.tests.map((x) => (
              <Link
                key={x.id}
                to={`/verification/tests/${x.id}`}
                className={`vc-tile vc-tile-${MARK_CLASS[testMark(x)]}`}
                title={MARK_LABEL[testMark(x)]}
              >
                <span className="mono small">
                  {x.technique || t("No technique")}
                  {showRules && x.links.length === 0 && <span className="vc-warn"> ⚠</span>}
                </span>
                <span>{x.title}</span>
              </Link>
            ))}
          </section>
        ))}
      </div>
    </div>
  );
}
