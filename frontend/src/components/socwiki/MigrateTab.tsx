import { anchorId } from "../../lib/socWiki/links";
import { Callout, Cite, Flag, H2, Rich, SourceList, WikiLink } from "./parts";

const CHANGES: [id: string, had: string, needs: string, kql: string, src: number[]][] = [
  ["threshold", "Threshold (“more than 5 results”)", "Count in the query. Keep `Timestamp` and `ReportId` of one real event with `arg_max`.", "r_threshold", [2, 4]],
  ["time", "Time filter that repeats the lookback", "Remove it: the service applies the lookback. For speed, filter on `ingestion_time()`.", "r_time_after", [2]],
  ["ws", "`workspace()` queries", "Not available yet {PLANNED}. Rewrite against local tables.", "r_ws", [4, 13]],
  ["functions", "Workspace functions", "Advanced Hunting functions, nested logic inlined. ASIM parsers work as they are.", "", [4]],
  ["watchlist", "Watchlist in an NRT rule", "Continuous rules can't look anything up: drop it, or run on a schedule.", "", [4]],
  ["tactics", "Several MITRE tactics", "One tactic per rule: pick one, or split into two detections.", "", [4]],
  ["suppress", "Suppression, or incident creation off", "No equivalent. Tighten the query, or resolve known-benign alerts with automation.", "", [4]],
  ["cf", "`_CF` columns from a DCR transformation", "Not in Defender tables: calculate the value in the query.", "r_cf", [5]],
  ["entities", "Entities mapped by hand", "Defender data: return `DeviceId`, `AccountSid` or `AccountUpn`; mapping is automatic. Sentinel data: map by hand, up to four pairs per entity {PREVIEW}.", "", [2]],
  ["details", "Dynamic severity, tactics or alert details", "Title and description take up to three `{{Column}}` each. The rest goes into custom details: 20 pairs, 4 KB per alert.", "", [2, 4]],
];

/** Moving analytics rules to custom detections: steps, per-rule changes, how the result runs. */
export default function MigrateTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">Move Sentinel analytics rules to Defender XDR custom detections: the steps, what to change in each rule, and how it runs afterwards.</p>

      <H2 anchor="steps">Steps</H2>
      <ol>
        <li>
          <b>Export the analytics rules</b> and paste the ARM template into the <WikiLink to={{ tab: "checker" }}>rule checker</WikiLink>.
        </li>
        <li>
          <b>Fix classic automation:</b> playbooks under “Alert automation (classic)” stopped on 15 March 2026 (
          <WikiLink to="#classic">how</WikiLink>). <Cite ids={[46, 17]} />
        </li>
        <li>
          <b>Find automation rules that use Analytic rule name.</b> They won't match a custom detection: rebuild them first (
          <WikiLink to="#logicapp">Logic App per rule</WikiLink>). <Cite ids={[4]} />
        </li>
        <li>
          <b>Convert in small batches,</b> with the migration tool <Flag k="PREVIEW" /> or by hand. ARM templates of analytics rules can't be
          imported as custom detections. <Cite ids={[4, 5]} />
        </li>
        <li>
          <b>Run old and new side by side.</b> The migrated rules' alerts are tagged; an alert tuning rule keeps duplicates out of the queue.
          Then turn the analytics rule off. <Cite ids={[5]} />
        </li>
        <li>
          <b>Only then stop sending Defender tables to Sentinel.</b> A rule that still reads them goes silent, with no warning. <Cite ids={[5, 22]} />
        </li>
      </ol>

      <H2 anchor="changes">What to change in each rule</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Analytics rule</th>
              <th scope="col">Custom detection</th>
              <th scope="col">KQL</th>
            </tr>
          </thead>
          <tbody>
            {CHANGES.map(([id, had, needs, q, src]) => (
              <tr key={id} id={anchorId("cv-" + id)}>
                <td>
                  <Rich text={had} />
                </td>
                <td>
                  <Rich text={needs} /> <Cite ids={src} />
                </td>
                <td>{q && <WikiLink to={"#q-" + q}>{q}</WikiLink>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <H2 anchor="schedule">How it runs</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Data</th>
              <th scope="col">Frequency</th>
              <th scope="col">Lookback</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Defender data, alone or with Sentinel data</td>
              <td>1 h / 3 h / 12 h / 24 h</td>
              <td>Fixed: 4 h / 12 h / 48 h / 30 days</td>
            </tr>
            <tr>
              <td>Sentinel-only data</td>
              <td>5 minutes to 14 days</td>
              <td>
                You choose <Flag k="PREVIEW" />
              </td>
            </tr>
            <tr>
              <td>One table, simple filters</td>
              <td>Continuous (NRT)</td>
              <td>As events stream in</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        <Rich text="Continuous rules: one supported table, generally available columns only, no `join`, `union`, `externaldata`, comment lines or lookups. No limit on how many." />{" "}
        <Cite ids={[2, 12]} />
      </p>
      <Callout kind="diff" title="Docs disagree">
        <p>
          Microsoft's pages disagree on whether <code>summarize</code> works in a continuous rule. Until they agree, keep continuous rules to
          filters and projections. <Cite ids={[2, 12]} />
        </p>
      </Callout>

      <H2 anchor="effects">What changes in behaviour</H2>
      <ul>
        <li>
          <b>Counts cover the whole lookback:</b> an hourly rule on Defender data counts 4 hours. Use <code>bin(Timestamp, 1h)</code> or{" "}
          <code>ingestion_time() &gt; ago(1h)</code>. <Cite ids={[2]} />
        </li>
        <li>
          <b>Saving runs it over the last 30 days:</b> expect a burst of old alerts. <Cite ids={[2]} />
        </li>
        <li>
          <b>Late events still match,</b> because custom detections evaluate <code>ingestion_time()</code>. Compare event time with alert
          time. <Cite ids={[2]} />
        </li>
        <li>
          <b>Identical results merge into one alert.</b> A changing count in the title or custom details raises a new alert on every run.{" "}
          <Cite ids={[2]} />
        </li>
      </ul>

      <H2 anchor="nothing">Nothing to convert</H2>
      <p>
        Microsoft security rules (incident creation rules) and Fusion: after onboarding, Defender's own incident creation and correlation
        replace them. <Cite ids={[19, 20, 48]} />
      </p>

      <SourceList ids={[2, 4, 5, 12, 13, 17, 19, 20, 22, 46, 48]} />
    </div>
  );
}
