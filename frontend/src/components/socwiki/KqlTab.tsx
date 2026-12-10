import { Callout, Cite, Eng, H2, Kql, Rich, SourceList, WikiLink } from "./parts";

const TIPS: [string, string, number[]][] = [
  ["Return the required columns", "`Timestamp` or `TimeGenerated`. On Defender tables also `ReportId`, plus `DeviceId` on endpoint tables. Without a time column the alert is stamped with the lookback window instead of the event time.", [2]],
  ["After a `summarize`, keep one real event", "Defender tables need the `Timestamp` and `ReportId` of one real event: `arg_max(Timestamp, ReportId)` keeps them.", [2, 4]],
  ["Don't repeat the lookback", "The service already filters to the lookback window. Drop `where Timestamp > ago(…)`; to narrow the window, filter on `ingestion_time()`.", [2]],
  ["Count per hour, not per lookback", "An hourly custom detection on Defender data counts four hours. Group by `bin(Timestamp, 1h)` or filter on `ingestion_time() > ago(1h)`.", [2]],
  ["Keep running counts out of the alert", "Matches merge into one alert only when entities, custom details and the dynamic title and description are identical. A changing count raises a new alert on every run.", [2]],
  ["Three placeholders, 20 custom details", "Title and description take up to three `{{Column}}` placeholders each. Other runtime values go into custom details: up to 20 pairs and 4 KB per alert.", [2]],
  ["Return identity columns for user actions", "`AccountObjectId` and the SID columns. Disable user and reset authentication need a SID column such as `AccountSid`.", [2]],
  ["Continuous rules stay simple", "One table from a supported list, only generally available columns. No `join`, `union` or `externaldata`, no comment lines, no lookups such as watchlists.", [2, 12]],
  ["Functions", "Advanced Hunting functions only, with nested logic inlined. Built-in ASIM parsers such as `_Im_NetworkSession` work as they are.", [4]],
  ["What doesn't carry over", "`workspace()` isn't supported in custom detections. Calculated `_CF` columns exist only in the workspace copy: calculate the value in the query.", [4, 5, 13]],
  ["Test before you save", "Custom detections have no simulation yet: run the query in Advanced Hunting. Saving runs it at once over the last 30 days, so expect a burst of historical alerts.", [1, 2]],
  ["Compare the event time with the alert time", "Late events still match a custom detection, because it evaluates `ingestion_time()`.", [2]],
];

/** KQL tips and the queries to keep at hand. */
export default function KqlTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">
        The rules that trip up converted and new detections, and the queries a SOC keeps at hand: which engine raised an alert, whether a
        rule is healthy, who changed it, plus rewrite snippets and worked examples. All queries are illustrative: run each one in Advanced
        Hunting before you rely on it.
      </p>

      <H2 anchor="tips">Tips for custom detection queries</H2>
      <dl className="sw-defs">
        {TIPS.map(([title, text, src]) => (
          <div key={title}>
            <dt>
              <Rich text={title} />
            </dt>
            <dd>
              <Rich text={text} /> <Cite ids={src} />
            </dd>
          </div>
        ))}
      </dl>

      <H2 anchor="which-engine">Which engine raised the alert?</H2>
      <p>
        Custom detections show <code>DetectionSource == "Custom detection"</code>. For scheduled and NRT analytics rules,{" "}
        <code>AlertName</code> is the rule name and <code>AlertType</code> is the rule ID. <Cite ids={[9, 10]} />
      </p>
      <Kql id="t_cd" />
      <Kql id="t_ar" />
      <p>
        Rules converted with the migration tool <Cite ids={[5]} />:
      </p>
      <Kql id="t_mig" />

      <H2 anchor="health">Rule health and changes</H2>
      <ul>
        <li>
          <Eng e="ar" /> Failed runs show in <code>SentinelHealth</code>, once health monitoring is turned on. <Cite ids={[8]} />
        </li>
        <li>
          <Eng e="cd" /> No health table yet: watch the Last run status column on Investigation &amp; response › Hunting › Custom detection
          rules. That page lists analytics rules too, but Run and Last run status only work for custom detections. <Cite ids={[3, 8]} />
        </li>
        <li>
          <Eng e="ar" /> <code>SentinelAudit</code> records every create, update and delete of a rule. <Eng e="cd" />{" "}
          <code>CloudAppEvents</code>, for Defender for Cloud Apps customers. <Cite ids={[1, 4, 8]} />
        </li>
      </ul>
      <Kql id="t_health" />
      <Kql id="t_audit" />

      <H2 anchor="rewrites">Rewrite snippets</H2>
      <p>
        From analytics rule to custom detection. The full list of changes is under{" "}
        <WikiLink to={{ tab: "engines", anchor: "convert" }}>Converting an analytics rule</WikiLink>.
      </p>
      <Kql id="r_threshold" />
      <Kql id="r_time_before" />
      <Kql id="r_time_after" />
      <Kql id="r_ws" />
      <Kql id="r_cf" />

      <H2 anchor="examples">Worked examples</H2>
      <h3>1. Brute force, then a successful sign-in</h3>
      <p>
        At least ten wrong-password failures for one user from one IP address, followed by a successful sign-in from that same IP. Result
        code <code>50126</code> is an invalid username or password; <code>0</code> is success.
      </p>
      <Kql id="ex1" />
      <h3>2. LSASS memory dump through comsvcs.dll</h3>
      <p>
        Attackers call the MiniDump export of <code>comsvcs.dll</code> through <code>rundll32.exe</code> to dump LSASS memory (MITRE
        ATT&amp;CK T1003.001). One Defender table and simple filters, so it can run continuously and act on the device.
      </p>
      <Kql id="ex2" />
      <Kql id="ex2_triage" />
      <h3>3. Phishing click, then a risky sign-in</h3>
      <p>
        A user opens a link that Defender for Office 365 flagged as phishing, and within two hours Microsoft Entra ID rates one of that
        user's sign-ins as medium or high risk. Only a custom detection can join the two without copying Defender data into Sentinel.
      </p>
      <Kql id="ex3" />
      <Kql id="ex3_triage" />

      <Callout kind="good" title="Good practice">
        <p>
          During a migration, old and new rules both alert while you validate, and the custom detection's alerts are tagged. An alert tuning
          rule keeps the duplicates out of your queue. <Cite ids={[5]} />
        </p>
      </Callout>

      <SourceList ids={[1, 2, 3, 4, 5, 8, 9, 10, 12, 13]} />
    </div>
  );
}
