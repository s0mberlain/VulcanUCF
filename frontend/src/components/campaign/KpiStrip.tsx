import type { TestCaseOut } from "../../api";
import { figures } from "../../lib/campaign";
import { t } from "../../i18n";

/**
 * The figures above a campaign: progress, three result counts and whose turn it is.
 * `blueVisible` is false for a red team account while the blue side is hidden; the results are
 * then shown as "–".
 */
export function KpiStrip({ tests, blueVisible = true }: { tests: TestCaseOut[]; blueVisible?: boolean }) {
  const f = figures(tests);
  const v = (n: number) => (blueVisible ? String(n) : "–");
  return (
    <section className="vc-kpis" aria-label={t("Campaign figures")}>
      <div className="card vc-kpi">
        <span className="vc-kpi-label">
          {t("Progress")} · {t("{a} / {b} tests closed", { a: f.done, b: f.total })}
        </span>
        <div
          className="vc-bar"
          role="progressbar"
          aria-valuenow={f.percent}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={t("Progress")}
        >
          <span style={{ width: `${f.percent}%` }} />
        </div>
        <span className="vc-kpi-value">{f.percent} %</span>
        {f.ready > 0 && <span className="kpi-sub">{t("+ {n} ready to close", { n: f.ready })}</span>}
      </div>
      <div className="card vc-kpi">
        <span className="vc-kpi-label">{t("Detected")}</span>
        <span className="vc-kpi-value vc-good">{v(f.detected)}</span>
      </div>
      <div className="card vc-kpi">
        <span className="vc-kpi-label">{t("Alerted only")}</span>
        <span className="vc-kpi-value vc-fair">{v(f.alertedOnly)}</span>
      </div>
      <div className="card vc-kpi">
        <span className="vc-kpi-label">{t("Missed (gaps)")}</span>
        <span className="vc-kpi-value vc-poor">{v(f.missed)}</span>
        {blueVisible && f.logged > 0 && <span className="kpi-sub">{t("+ {n} logged, no alert", { n: f.logged })}</span>}
      </div>
      <div className="card vc-kpi">
        <span className="vc-kpi-label">{t("Who's turn")}</span>
        <span className="vc-turns">
          <span className="vc-turn-red">{t("Red {n}", { n: f.red })}</span>
          <span aria-hidden="true">·</span>
          <span className="vc-turn-blue">{t("Blue {n}", { n: f.blue })}</span>
        </span>
      </div>
    </section>
  );
}
