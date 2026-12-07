import { Link } from "react-router-dom";
import { api, type CampaignRow, type TestGap } from "../api";
import { useAuth } from "../auth";
import { ErrorNote, useLoad } from "../components/ui";
import { fmtAgo, fmtDate } from "../lib/format";
import { OUTCOME_LABEL } from "../lib/tests";
import { t } from "../i18n";

const TONE: Record<string, string> = { blocked: "good", alerted: "good", logged: "fair", not_detected: "poor" };
const GAPS_SHOWN = 10;

/** Verification landing page: the running campaigns and the open detection gaps. */
export default function Verification() {
  const { can } = useAuth();
  const editor = can("admin", "analyst");
  const campaigns = useLoad<CampaignRow[]>(() => api.campaigns());
  const gaps = useLoad<TestGap[]>(() => api.testGaps(false));
  const running = (campaigns.data ?? []).filter((c) => c.status === "running");
  const open = gaps.data ?? [];

  return (
    <>
      <header className="page-header">
        <div>
          <h1>{t("Verification")}</h1>
          <div className="subtitle">{t("Running campaigns and the detection gaps that tests found.")}</div>
        </div>
        <div className="row-actions">
          <Link className="btn" to="/verification/library">
            {t("Test library")}
          </Link>
          <Link className="btn" to="/verification/quick-tests">
            {t("Quick tests")}
          </Link>
          {editor && (
            <Link className="btn btn-primary" to="/verification/campaigns?new=1">
              {t("+ New campaign")}
            </Link>
          )}
        </div>
      </header>

      <section className="stack-sm" aria-labelledby="runh">
        <div className="section-head">
          <h2 id="runh">
            {t("Running campaigns")} <span className="vc-count">{campaigns.data ? running.length : ""}</span>
          </h2>
          <Link to="/verification/campaigns" className="small">
            {t("All campaigns")}
          </Link>
        </div>
        <ErrorNote error={campaigns.error} />
        {!campaigns.data && !campaigns.error && <p className="muted small">{t("Loading…")}</p>}
        {campaigns.data && !running.length && (
          <div className="card">
            <p className="muted">{t("No campaign is running.")}</p>
          </div>
        )}
        {running.length > 0 && (
          <div className="vc-cards">
            {running.map((c) => (
              <CampaignCard key={c.id} c={c} />
            ))}
          </div>
        )}
      </section>

      <section className="stack-sm" aria-labelledby="gaph">
        <div className="section-head">
          <h2 id="gaph">
            {t("Open detection gaps")} <span className="vc-count">{gaps.data ? open.length : ""}</span>
          </h2>
          {open.length > 0 && (
            <Link to="/verification/gaps" className="small">
              {open.length > GAPS_SHOWN ? t("Show all {n} gaps", { n: open.length }) : t("Detection gaps")}
            </Link>
          )}
        </div>
        <ErrorNote error={gaps.error} />
        {!gaps.data && !gaps.error && <p className="muted small">{t("Loading…")}</p>}
        {gaps.data && !open.length && (
          <div className="card">
            <p className="muted">{t("No open gaps. Tests that log or miss an attack show up here.")}</p>
          </div>
        )}
        {open.length > 0 && (
          <div className="card table-card">
            <table className="table table-stack vc-gaps">
              <thead>
                <tr>
                  <th>{t("Technique")}</th>
                  <th>{t("Result")}</th>
                  <th>{t("Campaign")}</th>
                  <th>{t("Rule")}</th>
                  <th>{t("Found")}</th>
                </tr>
              </thead>
              <tbody>
                {open.slice(0, GAPS_SHOWN).map((g) => (
                  <tr key={`${g.test_id}-${g.l3_code}-${g.scope}`}>
                    <td>
                      <Link to={`/verification/tests/${g.test_id}`} className="vc-gap-tech" title={g.test_title}>
                        {g.technique ? (
                          <>
                            <span className="mono">{g.technique}</span> {g.technique_name}
                          </>
                        ) : (
                          g.test_title
                        )}
                      </Link>
                    </td>
                    <td data-label={t("Result")}>
                      <span className={`vc-mark vc-mark-${TONE[g.outcome]}`}>
                        <span className="vc-dot" aria-hidden="true" />
                        {OUTCOME_LABEL[g.outcome]}
                      </span>
                    </td>
                    <td data-label={t("Campaign")} className="vc-gap-campaign">
                      {g.campaign_id ? (
                        <Link to={`/verification/campaigns/${g.campaign_id}`} title={g.campaign_name ?? undefined}>
                          {g.campaign_name}
                        </Link>
                      ) : (
                        <span className="muted">{t("Quick test")}</span>
                      )}
                    </td>
                    <td data-label={t("Rule")} className="nowrap">
                      {g.l3_code ? (
                        <Link to={`/usecases/l3/${g.l3_code}`} className="mono small">
                          {g.l3_code}
                        </Link>
                      ) : (
                        <span className="vc-warn small">{t("no rule")}</span>
                      )}
                    </td>
                    <td data-label={t("Found")} className="small nowrap">
                      {fmtDate(g.executed_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function CampaignCard({ c }: { c: CampaignRow }) {
  const pct = c.tests ? Math.round((c.progress / c.tests) * 100) : 0;
  const red = c.accounts.map((a) => a.display_name || a.username).join(", ");
  const turns: [string, number, string][] = [
    [t("Red's turn {n}", { n: c.turns.red }), c.turns.red, "vc-turn-red"],
    [t("Blue's turn {n}", { n: c.turns.blue }), c.turns.blue, "vc-turn-blue"],
    [t("Ready to close {n}", { n: c.turns.ready }), c.turns.ready, "vc-ready"],
  ];
  const o = c.outcomes;
  const results: [string, number, string][] = o
    ? [
        [t("{n} detected", { n: o.blocked + o.alerted }), o.blocked + o.alerted, "good"],
        [t("{n} logged", { n: o.logged }), o.logged, "fair"],
        [t("{n} missed", { n: o.not_detected }), o.not_detected, "poor"],
      ]
    : [];
  return (
    <Link to={`/verification/campaigns/${c.id}`} className="card vc-card">
      <span className="vc-card-title" title={c.name}>
        {c.name}
      </span>
      <span className="small muted">
        {c.tests === 1 ? t("1 test") : t("{n} tests", { n: c.tests })}
        {red && ` · ${t("Red team")}: ${red}`}
        {c.follow_up_of && ` · ${t("follow-up of {name}", { name: c.follow_up_of.name })}`}
        {c.updated_at && ` · ${t("Updated {when}", { when: fmtAgo(c.updated_at) })}`}
      </span>
      <span className="vc-card-progress">
        <span className="vc-bar" aria-hidden="true">
          <span style={{ width: `${pct}%` }} />
        </span>
        <span className="vc-card-pct">
          {pct} % <span className="muted">{t("closed")}</span>
        </span>
      </span>
      {c.outcomes && (
        <span className="vc-card-row small">
          {results.map(([label, n, tone]) => (
            <span key={tone} className={`vc-mark vc-mark-${tone}` + (n ? "" : " vc-zero")}>
              <span className="vc-dot" aria-hidden="true" />
              {label}
            </span>
          ))}
        </span>
      )}
      <span className="vc-card-row small">
        {turns.map(([label, n, cls]) => (
          <span key={cls} className={n ? cls : "vc-zero"}>
            {label}
          </span>
        ))}
      </span>
    </Link>
  );
}
