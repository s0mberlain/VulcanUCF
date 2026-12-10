import { useState } from "react";
import { Core } from "../../lib/socWiki/core";
import { Callout, Cite, Eng, Flag, H2, SourceList, WikiLink } from "./parts";

type Mode = "ar" | "cdd" | "cds";
const FIXED: Record<number, number> = { 1: 4, 3: 12, 12: 48, 24: 720 };
const FREQ = [1, 3, 12, 24];
const LOOK = [1, 3, 4, 12, 24, 48];
const EVENT = 10 + 20 / 60; // 10:20
const LATE = 6;
const hrs = (h: number) => (h >= 48 && h % 24 === 0 ? `${h / 24} days` : h === 1 ? "1 hour" : `${h} hours`);

/** How far back each run looks, and how many runs see one event (the wiki's lookback explorer, as text). */
function LookbackCalc() {
  const [mode, setMode] = useState<Mode>("cdd");
  const [f, setF] = useState(1);
  const [look, setLook] = useState(1);
  const [late, setLate] = useState(false);
  const L = mode === "cdd" ? FIXED[f]! : look;
  const isLate = late && mode !== "ar";
  const n = Core.runsSeeing(f, L, isLate ? EVENT + LATE : EVENT);
  return (
    <div className="card sw-calc">
      <div className="sw-calc-ctl">
        <label className="field">
          Engine and data
          <select className="input input-sm" value={mode} onChange={(e) => setMode(e.target.value as Mode)}>
            <option value="ar">Analytics rule (scheduled)</option>
            <option value="cdd">Custom detection on Defender data</option>
            <option value="cds">Custom detection on Sentinel-only data</option>
          </select>
        </label>
        <label className="field">
          Frequency
          <select className="input input-sm" value={f} onChange={(e) => setF(Number(e.target.value))}>
            {FREQ.map((v) => (
              <option key={v} value={v}>
                Every {hrs(v)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Lookback
          {mode === "cdd" ? (
            <select className="input input-sm" value={L} disabled>
              <option value={L}>{hrs(L)} (fixed)</option>
            </select>
          ) : (
            <select className="input input-sm" value={look} onChange={(e) => setLook(Number(e.target.value))}>
              {LOOK.map((v) => (
                <option key={v} value={v}>
                  {hrs(v)}
                </option>
              ))}
            </select>
          )}
        </label>
        <label className="field-inline">
          <input type="checkbox" checked={isLate} disabled={mode === "ar"} onChange={(e) => setLate(e.target.checked)} /> The event arrives 6
          hours late
        </label>
      </div>
      <div className="sw-calc-out" aria-live="polite">
        <p className="sw-calc-big">
          <strong>{n}</strong> {n === 1 ? "run sees" : "runs see"} an event at 10:20
        </p>
        <ul>
          <li>
            Each run looks back <b>{hrs(L)}</b>, so a <code>count()</code> in this rule counts {hrs(L)} of events{L !== f ? `, not ${hrs(f)}` : ""}.
          </li>
          {mode !== "ar" && <li>Identical matches merge into one alert. <Cite ids={[2]} /></li>}
          {isLate && (
            <li>
              It still matches: custom detections evaluate <code>ingestion_time()</code>, so late events match even when their timestamps are
              older than the lookback. Compare the event time with the alert time. <Cite ids={[2]} />
            </li>
          )}
          {mode === "ar" && (
            <li>
              Late events in analytics rules: scheduled rules run with a built-in 5-minute delay; NRT rules query ingestion time.{" "}
              <Cite ids={[11]} />
            </li>
          )}
          {mode === "cds" && (
            <li>
              Sentinel-only custom detections let you choose the lookback <Flag k="PREVIEW" />, and run every 5 minutes to 14 days.{" "}
              <Cite ids={[1, 2]} />
            </li>
          )}
        </ul>
      </div>
    </div>
  );
}

/** Scheduling and near-real-time in both engines. */
export default function SchedulingTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">
        The same query can behave differently in the two engines, because each run looks back over a different window. Pick the run mode
        first: it decides the lookback, what counts mean, and how fast an alert arrives.
      </p>

      <H2 anchor="frequencies">Frequencies and lookbacks</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Engine and data</th>
              <th scope="col">Frequency</th>
              <th scope="col">Lookback</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>
                <Eng e="ar" /> Scheduled rule
              </td>
              <td>5 minutes to 14 days</td>
              <td>You choose, up to 14 days</td>
            </tr>
            <tr>
              <td>
                <Eng e="ar" /> NRT rule
              </td>
              <td>Every minute</td>
              <td>Events ingested in the previous minute</td>
            </tr>
            <tr>
              <td>
                <Eng e="cd" /> Defender data (alone or with Sentinel data)
              </td>
              <td>Every 1 h / 3 h / 12 h / 24 h</td>
              <td>Fixed: 4 h / 12 h / 48 h / 30 days</td>
            </tr>
            <tr>
              <td>
                <Eng e="cd" /> Sentinel-only data
              </td>
              <td>Custom: 5 minutes to 14 days</td>
              <td>
                You choose <Flag k="PREVIEW" />
              </td>
            </tr>
            <tr>
              <td>
                <Eng e="cd" /> Either
              </td>
              <td>Continuous (NRT)</td>
              <td>As events stream in</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="muted small">
        <Cite ids={[2, 11]} />
      </p>

      <H2 anchor="calc">Which window does a run see?</H2>
      <LookbackCalc />

      <H2 anchor="sch-effects">Four effects you'll notice</H2>
      <ol>
        <li>
          <b>Thresholds count four hours, not one.</b> In an hourly custom detection on Defender data, <code>count() &gt; 20</code> counts
          events from the last four hours. For “20 in one hour”, group by <code>bin(Timestamp, 1h)</code> or filter on{" "}
          <code>ingestion_time() &gt; ago(1h)</code>, as in <WikiLink to="#q-r_threshold">r_threshold</WikiLink>. <Cite ids={[2]} />
        </li>
        <li>
          <b>Old activity can still raise an alert.</b> Custom detections evaluate <code>ingestion_time()</code>, so events that arrive late
          can still match, even when their timestamps are older than the lookback. Always compare the event time with the alert time.{" "}
          <Cite ids={[2]} />
        </li>
        <li>
          <b>A new rule looks back 30 days.</b> Saving a custom detection runs it at once over the last 30 days of data. Expect a burst of
          historical alerts, and test the query in Advanced Hunting first. <Cite ids={[2]} />
        </li>
        <li>
          <b>Changing details create new alerts.</b> Matches merge into one alert only when the entities, custom details and dynamic title and
          description are identical. A running count in the title or custom details can create a new alert on every run. <Cite ids={[2]} />
        </li>
      </ol>
      <Callout kind="good" title="Good practice">
        <p>
          Don't add <code>where Timestamp &gt; ago(…)</code> to “match” the lookback: the service already filters to the lookback window.
          Filter on time only to narrow to part of it. For speed, Microsoft's own example filters on <code>ingestion_time()</code> to match the
          run frequency. <Cite ids={[2]} />
        </p>
      </Callout>

      <H2 anchor="nrt">NRT analytics rule or continuous custom detection?</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Aspect</th>
              <th scope="col">
                <Eng e="ar" /> NRT analytics rule
              </th>
              <th scope="col">
                <Eng e="cd" /> Continuous custom detection
              </th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>When it runs</td>
              <td>Every minute, on events ingested in the previous minute, with a two-minute delay</td>
              <td>As events stream in, so ingestion delay doesn't matter</td>
            </tr>
            <tr>
              <td>Data</td>
              <td>Several tables and workspaces</td>
              <td>One table from a supported list; only generally available columns</td>
            </tr>
            <tr>
              <td>Query</td>
              <td>Joins and watchlist lookups allowed</td>
              <td>
                Supported KQL features only: no <code>join</code>, <code>union</code> or <code>externaldata</code>, no comment lines, no lookups
                such as watchlists
              </td>
            </tr>
            <tr>
              <td>How many</td>
              <td>At most 50 per customer</td>
              <td>No limit</td>
            </tr>
            <tr>
              <td>Response</td>
              <td>A playbook through an automation rule</td>
              <td>Native actions, such as isolating a device</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="muted small">
        <Cite ids={[2, 4, 11, 12]} />
      </p>
      <Callout kind="tip" title="How to pick">
        <ul>
          <li>
            Several tables, a join or a watchlist in near real time → <Eng e="ar" /> NRT analytics rule.
          </li>
          <li>
            One table with simple filters → <Eng e="cd" /> continuous custom detection. Microsoft introduced the continuous frequency partly so
            that automated response happens faster. <Cite ids={[2]} />
          </li>
          <li>
            Correlation logic that doesn't need to be near real time → <Eng e="cd" /> scheduled custom detection.
          </li>
        </ul>
      </Callout>
      <Callout kind="diff" title="Docs disagree">
        <p>
          Is <code>summarize</code> allowed in a continuous custom detection? The custom detection article (22 Nov 2026) shows a{" "}
          <code>summarize … arg_max(Timestamp, ReportId), count() by DeviceId</code> sample and calls it compatible with Continuous (NRT)
          frequency. The “Supported KQL features” page it links to (17 Nov 2026) says <code>summarize</code> isn't supported, because
          transformations act on one record at a time. Until they agree, write continuous rules with filters and projections only, and check
          whether the wizard offers Continuous for your query. <Cite ids={[2, 12]} />
        </p>
      </Callout>

      <SourceList ids={[1, 2, 4, 11, 12]} />
    </div>
  );
}
