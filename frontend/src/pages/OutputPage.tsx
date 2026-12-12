import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type OutputSummary } from "../api";
import { useAuth } from "../auth";
import OutputChart, { OutputLegend } from "../components/OutputChart";
import { ErrorNote, useLoad } from "../components/ui";
import { fmtNum, pct } from "../lib/format";
import { t } from "../i18n";
import { HelpTip, PageHelp, WithHelp } from "../components/HelpTip";

export default function OutputPage() {
  const { can } = useAuth();
  const [months, setMonths] = useState(12);
  const sum = useLoad<OutputSummary>(() => api.outputSummary(months), [months]);
  const [limit, setLimit] = useState(15);
  const s = sum.data;
  const tt = s?.totals;
  const last = s?.months[s.months.length - 1];
  const prev = s?.months[s.months.length - 2];

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Output metrics")}<PageHelp /></h1>
          <div className="subtitle">{t("Alerts, incidents and false positives per rule and month")}</div>
        </div>
        <div className="row-actions">
          <select
            className="input input-sm"
            aria-label={t("Period")}
            value={months}
            onChange={(e) => setMonths(Number(e.target.value))}
          >
            <option value={3}>{t("Last 3 months")}</option>
            <option value={6}>{t("Last 6 months")}</option>
            <option value={12}>{t("Last 12 months")}</option>
            <option value={24}>{t("Last 24 months")}</option>
          </select>
          <a className="btn btn-sm" href="/api/export/output-metrics.csv" download>
            {t("Export CSV")}
          </a>
          {can("admin", "analyst") && (
            <Link className="btn btn-sm" to="/settings/data#output-import">
              {t("Import incidents or figures")}
            </Link>
          )}
        </div>
      </header>
      <ErrorNote error={sum.error} />

      <section className="kpi-grid" aria-label={t("Totals")}>
        <div className="card kpi">
          <span className="kpi-label-row">
            <span className="kpi-label">{t("Alerts")}</span>
            <HelpTip k="alerts" />
          </span>
          <span className="kpi-value">{tt ? fmtNum(tt.alerts) : "–"}</span>
          <span className="kpi-sub">{s ? t("{n} rules reporting", { n: s.rules_reporting }) : "…"}</span>
        </div>
        <div className="card kpi">
          <span className="kpi-label-row">
            <span className="kpi-label">{t("Incidents")}</span>
            <HelpTip k="incidents" />
          </span>
          <span className="kpi-value">{tt ? fmtNum(tt.incidents) : "–"}</span>
          <span className="kpi-sub">
            {tt && tt.alerts ? t("{p} of alerts", { p: pct(tt.incidents / tt.alerts, 1) }) : "…"}
          </span>
        </div>
        <div className="card kpi">
          <span className="kpi-label-row">
            <span className="kpi-label">{t("False positive rate")}</span>
            <HelpTip k="fp_rate" />
          </span>
          <span className="kpi-value">{tt ? pct(tt.fp_rate) : "–"}</span>
          <span className="kpi-sub">
            {last && prev && last.fp_rate !== null && prev.fp_rate !== null
              ? t("This month {a}, last month {b}", { a: pct(last.fp_rate), b: pct(prev.fp_rate) })
              : t("{n} false positives", { n: tt?.false_positives ?? 0 })}
          </span>
        </div>
        <div className="card kpi">
          <span className="kpi-label-row">
            <span className="kpi-label">{t("False negatives")}</span>
            <HelpTip k="false_negatives" />
          </span>
          <span className="kpi-value">{tt ? tt.false_negatives : "–"}</span>
          <span className="kpi-sub">{t("Missed attacks found later (pentest, incident review)")}</span>
        </div>
      </section>

      <section className="card stack" aria-labelledby="mt">
        <div className="section-head">
          <h2 id="mt">{t("Alerts per month")}</h2>
          <OutputLegend />
        </div>
        {s && <OutputChart data={s.months} height={200} />}
      </section>

      <div className="split">
        <section className="card table-card split-main" aria-labelledby="nr">
          <div className="table-title filters">
            <h2 id="nr">{t("Rules by false positives")}</h2>
            <span className="grow" />
            <span className="small muted">{t("Tuning these first cuts the most noise")}</span>
          </div>
          <div className="scroll-x">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("Rule")}</th>
                  <th className="num">{t("Months")}</th>
                  <th className="num">{t("Alerts")}</th>
                  <th className="num">{t("Incidents")}</th>
                  <th className="num">{t("False pos.")}</th>
                  <th style={{ width: "18%" }}>
                    <WithHelp k="fp_rate">{t("FP rate")}</WithHelp>
                  </th>
                </tr>
              </thead>
              <tbody>
                {s?.rules.slice(0, limit).map((r) => (
                  <tr key={r.code}>
                    <td>
                      <Link className="rule-link" to={`/usecases/l3/${r.code}`}>
                        <span className="mono small muted">{r.code}</span>
                        <span>{r.name}</span>
                      </Link>
                    </td>
                    <td className="num">{r.months}</td>
                    <td className="num">{fmtNum(r.alerts)}</td>
                    <td className="num">{fmtNum(r.incidents)}</td>
                    <td className="num strong">{fmtNum(r.false_positives)}</td>
                    <td>
                      <div className="fp-cell">
                        <div className="bar">
                          <div className="bar-fp" style={{ width: `${(r.fp_rate ?? 0) * 100}%` }} />
                        </div>
                        <span className="small num-cell">{pct(r.fp_rate)}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {s && !s.rules.length && (
            <p className="muted empty-flat">
              {t("No output metrics yet. Enter them on a rule's page or import a CSV file under Settings › Data exchange.")}
            </p>
          )}
          {s && s.rules.length > limit && (
            <div className="row-actions start" style={{ padding: "12px 16px" }}>
              <button type="button" className="btn btn-sm" onClick={() => setLimit((n) => n + 50)}>
                {t("Show more (")}
                {s.rules.length - limit} {t("left)")}
              </button>
            </div>
          )}
        </section>
      </div>
    </>
  );
}
