import { anchorId } from "../../lib/socWiki/links";
import { Cite, H2, Kql, Rich, SourceList } from "./parts";

const TIPS: [id: string, title: string, text: string, src: number[]][] = [
  ["cols", "Return the required columns", "`Timestamp` or `TimeGenerated`; on Defender tables also `ReportId`, on endpoint tables `DeviceId`. Without a time column the alert gets the lookback time.", [2]],
  ["arg-max", "After `summarize`, keep one real event", "`arg_max(Timestamp, ReportId)` keeps the columns Defender tables need.", [2, 4]],
  ["users", "Return identity columns for user actions", "`AccountObjectId` and a SID column such as `AccountSid`.", [2]],
  ["counts", "Keep counts out of the alert", "A changing count in the title or custom details raises a new alert on every run.", [2]],
  ["test", "Test before you save", "There's no simulation for custom detections yet: run the query in Advanced Hunting.", [1, 2]],
];

/** Query rules, rewrites, monitoring queries and worked examples for custom detections. */
export default function KqlTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">Query rules for custom detections, rewrite snippets and the queries to monitor them. Test every query in Advanced Hunting.</p>

      <H2 anchor="tips">Query rules</H2>
      <dl className="sw-defs">
        {TIPS.map(([id, title, text, src]) => (
          <div key={id} id={anchorId(id)}>
            <dt>
              <Rich text={title} />
            </dt>
            <dd>
              <Rich text={text} /> <Cite ids={src} />
            </dd>
          </div>
        ))}
      </dl>

      <H2 anchor="rewrites">Rewrites</H2>
      <Kql id="r_threshold" />
      <Kql id="r_time_before" />
      <Kql id="r_time_after" />
      <Kql id="r_ws" />
      <Kql id="r_cf" />

      <H2 anchor="monitor">Monitoring</H2>
      <p>
        No health table yet: watch Last run status under Investigation &amp; response › Hunting › Custom detection rules. <Cite ids={[3, 8]} />
      </p>
      <p>
        Alerts from custom detections, and from rules the migration tool converted: <Cite ids={[9, 10, 5]} />
      </p>
      <Kql id="t_cd" />
      <Kql id="t_mig" />
      <p>
        Who changed a custom detection (<code>CloudAppEvents</code>, for Defender for Cloud Apps customers): <Cite ids={[1, 4]} />
      </p>
      <Kql id="t_audit" />

      <H2 anchor="examples">Examples</H2>
      <p>LSASS dump through comsvcs.dll: one Defender table and simple filters, so it runs continuously and can isolate the device.</p>
      <Kql id="ex2" />
      <Kql id="ex2_triage" />
      <p>Phishing click, then a risky sign-in within two hours: joins Defender and Sentinel data without ingesting the Defender side.</p>
      <Kql id="ex3" />
      <Kql id="ex3_triage" />
      <p>Brute force, then a successful sign-in from the same IP: Sentinel-only data.</p>
      <Kql id="ex1" />

      <SourceList ids={[1, 2, 3, 4, 5, 8, 9, 10]} />
    </div>
  );
}
