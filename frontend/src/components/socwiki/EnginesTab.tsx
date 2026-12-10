import { Fragment, useState } from "react";
import { WIKI, type CapStatus } from "../../lib/socWiki/data";
import { anchorId } from "../../lib/socWiki/links";
import { Callout, Cite, Eng, Flag, H2, Kql, Rich, SourceList, WikiLink } from "./parts";

function DecisionTree() {
  const tree = WIKI.tree;
  const [path, setPath] = useState<{ id: string; yes?: boolean }[]>([{ id: tree.start }]);
  const cur = path[path.length - 1]!.id;
  const q = tree.questions[cur];
  const r = tree.results[cur];
  const answer = (yes: boolean) => {
    if (!q) return;
    setPath((p) => [...p.slice(0, -1), { id: cur, yes }, { id: yes ? q.onYes : q.onNo }]);
  };
  const asked = path.slice(0, -1);
  return (
    <div className="card sw-tree" aria-live="polite">
      {asked.length > 0 && (
        <ol className="sw-tree-trail">
          {asked.map((s) => (
            <li key={s.id}>
              {tree.questions[s.id]?.text} <b>{s.yes ? "Yes" : "No"}</b>
            </li>
          ))}
        </ol>
      )}
      {q && (
        <>
          <p className="sw-k">Question {asked.length + 1} of up to 4</p>
          <h3>{q.text}</h3>
          <p className="muted">{q.help}</p>
          <div className="sw-tree-btns">
            <button type="button" className="btn" onClick={() => answer(true)}>
              Yes
            </button>
            <button type="button" className="btn" onClick={() => answer(false)}>
              No
            </button>
          </div>
        </>
      )}
      {r && (
        <div className={"sw-tree-result m-" + r.engine}>
          <p className="sw-k">Use</p>
          <h3>
            <Eng e={r.engine} /> {r.title}
          </h3>
          <p>{r.body}</p>
          <p className="sw-tree-links">
            {r.links.map((l, i) => (
              <Fragment key={l.label}>
                {i ? " · " : ""}
                <WikiLink to={{ tab: l.tab, anchor: l.anchor || undefined }}>{l.label}</WikiLink>
              </Fragment>
            ))}
          </p>
        </div>
      )}
      {asked.length > 0 && (
        <div className="sw-tree-btns">
          <button type="button" className="btn btn-sm" onClick={() => setPath((p) => (p.length > 1 ? [...p.slice(0, -2), { id: p[p.length - 2]!.id }] : p))}>
            Back
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setPath([{ id: tree.start }])}>
            Start again
          </button>
        </div>
      )}
      <p className="muted small">
        The first three questions catch what custom detections can't do yet; everything else becomes a custom detection. <Cite ids={tree.sources} />
      </p>
    </div>
  );
}

const CAP_LABEL: Record<CapStatus, string> = { yes: "Yes", no: "No", partial: "Partial", planned: "Planned", preview: "Preview", info: "" };

function CapCell({ c }: { c: { status: CapStatus; note?: string } }) {
  return (
    <>
      {CAP_LABEL[c.status] && <span className={"sw-cap m-" + c.status}>{CAP_LABEL[c.status]}</span>}
      {c.note && <span className="sw-cap-note">{c.note}</span>}
    </>
  );
}

function Matrix() {
  const { groups, rows } = WIKI.capabilities;
  return (
    <div className="sw-table-wrap">
      <table className="table sw-table sw-matrix">
        <thead>
          <tr>
            <th scope="col">Capability</th>
            <th scope="col">
              <Eng e="ar" /> Analytics rule
            </th>
            <th scope="col">
              <Eng e="cd" /> Custom detection
            </th>
            <th scope="col">Sources</th>
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.id}>
            <tr className="sw-group-row">
              <th scope="colgroup" colSpan={4}>
                {g.label}
              </th>
            </tr>
            {rows
              .filter((r) => r.group === g.id)
              .map((r) => (
                <tr key={r.id} id={anchorId("cap-" + r.id)}>
                  <td>
                    {r.capability}
                    {r.flags?.map((f) => (
                      <span key={f}>
                        {" "}
                        <Flag k={f} />
                      </span>
                    ))}
                  </td>
                  <td>
                    <CapCell c={r.ar} />
                  </td>
                  <td>
                    <CapCell c={r.cd} />
                  </td>
                  <td>
                    <Cite ids={r.sources} />
                  </td>
                </tr>
              ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}

const CONVERT: [string, string, string, number[]][] = [
  ["A threshold setting (“number of results greater than 5”)", "The count in the query. `arg_max` keeps the `Timestamp` and `ReportId` of one real event, which Defender tables need", "r_threshold", [2, 4]],
  ["Time filters that repeat the lookback", "Nothing: the service already filters to the lookback. For speed, filter on ingestion time to match the run frequency", "r_time_after", [2]],
  ["Cross-workspace queries (`workspace()`)", "Not supported. Rewrite against local tables, redesign the detection, or keep the analytics rule", "r_ws", [4, 13]],
  ["Workspace functions, sometimes nested", "Advanced Hunting functions (Shared functions or My functions), with nested logic inlined. Built-in ASIM parsers such as `_Im_NetworkSession` work as they are", "", [4]],
  ["An NRT rule that joins a watchlist (for example VIP accounts)", "Continuous rules can't look anything up. Drop the enrichment, or keep it and run the rule on a schedule", "", [4]],
  ["Several MITRE tactics (for example Initial Access and Credential Access)", "One tactic per rule: pick the most relevant, or split the logic into two detections", "", [4]],
  ["Suppression (“stop running for 1 hour after an alert”), or alerts with incident creation turned off", "No equivalent for either. Refine the query and resolve known-benign alerts with automation. Keep alert-only rules as analytics rules", "", [4]],
  ["Calculated `_CF` columns added by a DCR transformation at ingestion", "Defender tables don't have them. Calculate the value in the query", "r_cf", [5]],
  ["Every entity mapped by hand (for example Account from `UserPrincipalName`)", "On Defender data, return identifier columns such as `DeviceId`, `AccountSid` or `AccountUpn` and mapping is automatic. On Sentinel data, pick an identifier and a column for each entity: up to four pairs per entity {PREVIEW}", "", [2]],
  ["Severity, tactics or any alert property overridden from query results", "Title and description take up to three `{{Column}}` placeholders each. Move every other runtime value into custom details: up to 20 pairs and 4 KB per alert", "", [2, 4]],
];

const SCENARIOS: [string, string, string, string, string, number[]][] = [
  ["Endpoint behaviour you must stop in seconds, such as an LSASS dump", "cd", "Continuous, one Defender table, filters only", "Native actions: isolate the device, collect an investigation package (R3)", "Checks events as they stream in and acts without a playbook. Return `DeviceId`.", [2]],
  ["Defender data joined with Sentinel data, such as a phishing click, then a risky sign-in", "cd", "Every 1, 3, 12 or 24 hours", "User actions need `AccountObjectId` or a SID. Email: R5, or R4 for this rule only", "Joins both stores without ingesting the Defender side.", [1, 2]],
  ["Several Defender tables, or a count over time on Defender data", "cd", "Every 1 hour (4-hour lookback) or slower", "Native actions if the columns are returned", "Count per hour with `bin(Timestamp, 1h)` or `ingestion_time()`, because the lookback is fixed.", [2]],
  ["Sentinel-only logic, no automation tied to the rule", "cd", "Custom frequency, 5 minutes to 14 days", "Defender incident email notifications (R5)", "Custom detections run on Sentinel-only data too. No native actions on that data.", [2]],
  ["Sentinel-only logic that must start a Logic App or send email for this one rule", "ar", "Scheduled", "Incident automation rule scoped by Analytic rule name, plus the “Alerts added” twin (R1)", "Automation rules can name analytics rules, not custom detections yet.", [1, 28]],
  ["Near real time with a join, several tables or a watchlist, such as VIP accounts", "ar", "NRT rule, at most 50 per customer", "R1, or one playbook run per alert with R2", "Continuous custom detections take one table and no lookups.", [2, 4, 11]],
  ["A query across workspaces, a rule on a secondary workspace, or MSSP isolation", "ar", "Scheduled or NRT", "R1 or R2", "Planned for custom detections, not available.", [1, 4]],
  ["An enrichment rule that should raise alerts but no incidents", "ar", "Incident creation off", "Alert trigger, one playbook run per alert (R2)", "Custom detections have no alert-only mode.", [1, 27]],
  ["A noisy rule that needs to pause after it fires", "ar", "For now", "Auto-resolve known-benign alerts with an automation rule", "No suppression in custom detections; the alternative is a tighter query.", [4]],
  ["A healthy rule that a ticketing or email Logic App depends on by name", "ar", "Keep it", "The existing automation rule", "Rebuild the automation as R4 first, then convert.", [4, 5]],
  ["A rule on Defender tables streamed into Sentinel, before you move to ISOC", "cd", "After side-by-side validation", "Rebuild the automation before the switch", "The analytics rule goes silent when ingestion stops, with no warning.", [5, 22]],
  ["Per-alert automation on Defender XDR alerts", "", "Either engine", "Enhanced alert trigger and a generated Python playbook (R6) {PREVIEW}", "The classic alert trigger fires only for Sentinel alerts.", [26, 48]],
  ["Defender only, with no Sentinel workspace", "cd", "Any frequency on Defender data", "Native actions, automated investigation (AIR) and Defender incident email notifications", "No automation rules or playbooks without a workspace.", [28, 48]],
];

/** Custom vs analytics: which engine, why, and how to convert. */
export default function EnginesTab() {
  const capSources = WIKI.capabilities.rows.flatMap((r) => r.sources);
  return (
    <div className="sw-doc">
      <p className="sw-lead">
        Both engines run KQL and raise alerts that land in the same incident queue. They differ in where they read data, how they run, and
        what they can do when they fire. Start with the four questions; the first three catch what custom detections can't do yet.
      </p>

      <DecisionTree />

      <div className="sw-lanes">
        <section className="sw-lane m-ar">
          <p className="sw-k">
            <Eng e="ar" /> Analytics rule
          </p>
          <h3>Keep an analytics rule where a blocker applies</h3>
          <ul>
            <li>
              Another workspace: <code>workspace()</code> queries, rules on secondary workspaces, MSSP query isolation
            </li>
            <li>Alerts without incidents</li>
            <li>Suppression after an alert</li>
            <li>Several MITRE tactics on one rule</li>
            <li>Automation tied to the rule's name</li>
            <li>Near real time across tables, joins or watchlists (NRT analytics rule)</li>
          </ul>
          <p className="muted small">
            <WikiLink to={{ tab: "engines", anchor: "matrix" }}>Every gap, side by side</WikiLink> <Cite ids={[1, 4]} />
          </p>
        </section>
        <section className="sw-lane m-cd">
          <p className="sw-k">
            <Eng e="cd" /> Custom detection
          </p>
          <h3>Build new detections as custom detections</h3>
          <ul>
            <li>Query Defender XDR tables where they live: no ingestion bill</li>
            <li>Native response: isolate a device, disable a user, quarantine a file</li>
            <li>Continuous (NRT) rules, with no limit on how many</li>
            <li>Sentinel-only data too, every 5 minutes to 14 days</li>
            <li>Join Defender and Sentinel data in one rule</li>
          </ul>
          <p className="muted small">
            <Cite ids={[1, 2, 6]} />
          </p>
        </section>
      </div>

      <H2 anchor="adds">What custom detections add</H2>
      <dl className="sw-defs">
        <div>
          <dt>Native response</dt>
          <dd>
            Isolate a device, disable a user, quarantine a file or move an email, straight from the rule. Analytics rules call a playbook
            instead. <Cite ids={[2]} />
          </dd>
        </div>
        <div>
          <dt>Streaming detection</dt>
          <dd>
            Continuous rules check events as they stream in, with no limit on how many you create. NRT analytics rules run every minute, at
            most 50 per customer. <Cite ids={[1, 11]} />
          </dd>
        </div>
        <div>
          <dt>Defender data stays in place</dt>
          <dd>
            Query Defender XDR tables where they live and join them with Sentinel data, with no ingestion bill. Analytics rules need those
            tables streamed into the workspace. Advanced Hunting only has Sentinel tables once a workspace is onboarded to the Defender
            portal. <Cite ids={[1, 6]} />
          </dd>
        </div>
      </dl>

      <H2 anchor="cheat">Cheat sheet</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">If you need…</th>
              <th scope="col">Use</th>
            </tr>
          </thead>
          <tbody>
            {(
              [
                ["A new detection on Defender XDR telemetry", "{CD} Custom detection; continuous if it reads one table"],
                ["A new detection on Sentinel-only data", "{CD} Custom detection, every 5 minutes to 14 days"],
                ["Automatic isolation or account disabling", "{CD} Custom detection with response actions"],
                ["Near real time across tables, joins or watchlists", "{AR} NRT analytics rule"],
                ["A query across workspaces, or MSSP isolation", "{AR} Analytics rule"],
                ["Alert-only rules, suppression, several tactics", "{AR} Analytics rule, for now"],
                ["A healthy rule that automation depends on", "{AR} Keep it until the automation is rebuilt"],
                ["To stop paying to ingest Defender tables", "Convert and validate the rules first, then stop"],
              ] as const
            ).map(([need, use]) => (
              <tr key={need}>
                <td>{need}</td>
                <td>
                  <Rich text={use} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted small">
        <b>Never</b> stop sending Defender tables to Sentinel before every rule that reads them has been converted and validated. <Cite ids={[5]} />
      </p>

      <H2 anchor="scenarios">Scenario guide: engine and automation together</H2>
      <p>
        The detection and the automation are one decision: what has to happen when the rule fires can decide the engine. Find the row
        closest to your rule, or paste the query into the rule checker. <Flag k="OPINION" />
      </p>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Scenario</th>
              <th scope="col">Engine and how it runs</th>
              <th scope="col">When it fires</th>
              <th scope="col">Why</th>
            </tr>
          </thead>
          <tbody>
            {SCENARIOS.map(([s, e, how, fires, why, src]) => (
              <tr key={s}>
                <td>{s}</td>
                <td>
                  {e && <Eng e={e} />} {how}
                </td>
                <td>
                  <Rich text={fires} />
                </td>
                <td>
                  <Rich text={why} /> <Cite ids={src} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <H2 anchor="paths">New SOC or existing SOC?</H2>
      <div className="sw-lanes">
        <section className="sw-lane">
          <h3>Starting out</h3>
          <p className="muted">New detections, or a SOC that's new to the Defender portal.</p>
          <ol>
            <li>
              <b>Decide on a Sentinel workspace.</b> Without one there are no analytics rules, automation rules or Logic App playbooks.
              Onboarded to the Defender portal, you get both engines. <Cite ids={[28, 48]} />
            </li>
            <li>
              <b>Build detections as custom detections:</b> continuous for single-table behaviour, scheduled for correlation and counts.{" "}
              <Cite ids={[1, 2]} />
            </li>
            <li>
              <b>Return the right columns:</b> <code>Timestamp</code>, <code>ReportId</code> on Defender tables, <code>DeviceId</code> on
              endpoint tables, plus <code>AccountObjectId</code> and the SIDs for user actions. <Cite ids={[2]} />
            </li>
            <li>
              <b>Contain with native actions,</b> piloted as alert-only first. <Cite ids={[2]} />
            </li>
            <li>
              <b>Email:</b> Defender incident email notifications. For one rule, a fixed alert-title prefix from day one, so a broad
              automation rule can filter on it (R4). <Cite ids={[30, 28]} />
            </li>
            <li>
              <b>Check each new query in the rule checker</b> before you save it: saving runs it over the last 30 days at once.{" "}
              <Cite ids={[2]} />
            </li>
          </ol>
        </section>
        <section className="sw-lane">
          <h3>Running Sentinel already</h3>
          <p className="muted">Hundreds of analytics rules, automation rules and playbooks.</p>
          <ol>
            <li>
              <b>Export your analytics rules</b> and paste the ARM template into the rule checker. It sorts them into convertible, needs
              rewrite and keep.
            </li>
            <li>
              <b>Find classic automation:</b> playbooks under “Alert automation (classic)” stopped on 15 March 2026. See{" "}
              <WikiLink to="#classic">leftover classic automation</WikiLink>. <Cite ids={[46, 17]} />
            </li>
            <li>
              <b>List automation rules that use Analytic rule name.</b> Their rules stay analytics rules until that automation is rebuilt.{" "}
              <Cite ids={[4]} />
            </li>
            <li>
              <b>Convert in small batches,</b> with the migration tool <Flag k="PREVIEW" /> or by hand. Run old and new side by side and keep
              duplicates out of the queue with an alert tuning rule. <Cite ids={[5]} />
            </li>
            <li>
              <b>Rebuild automation in the Defender portal:</b> native actions (R3), email notifications (R5), broad incident rules with a
              Logic App filter (R4).
            </li>
            <li>
              <b>Only then cut Defender table ingestion</b> for ISOC. <Cite ids={[5, 22]} />
            </li>
            <li>
              <b>Leave healthy rules with automation alone,</b> and review blockers as parity lands.
            </li>
          </ol>
        </section>
      </div>

      <H2 anchor="convert">Converting an analytics rule: the ten changes</H2>
      <p>What the analytics rule did, and what the custom detection needs instead.</p>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">#</th>
              <th scope="col">The analytics rule had…</th>
              <th scope="col">The custom detection needs…</th>
              <th scope="col">KQL</th>
              <th scope="col">Sources</th>
            </tr>
          </thead>
          <tbody>
            {CONVERT.map(([had, needs, q, src], i) => (
              <tr key={i} id={anchorId("cv-" + (i + 1))}>
                <td>{i + 1}</td>
                <td>
                  <Rich text={had} />
                </td>
                <td>
                  <Rich text={needs} />
                </td>
                <td>{q && <WikiLink to={"#q-" + q}>{q}</WikiLink>}</td>
                <td>
                  <Cite ids={src} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul>
        <li>
          Analytics-rule ARM templates can't be imported as custom detections. <Cite ids={[4]} />
        </li>
        <li>
          Alert-level automation doesn't carry over; rebuild it in Defender once the custom detection exists. <Cite ids={[4]} />
        </li>
        <li>
          After onboarding, Defender's own incident creation and correlation replace Microsoft security rules (incident creation rules)
          and Fusion: nothing to convert there. <Cite ids={[19, 20, 48]} />
        </li>
      </ul>
      <Kql id="r_threshold" />

      <H2 anchor="ar-portal">Analytics rules in the Defender portal</H2>
      <ul>
        <li>
          Analytics rules live under Microsoft Sentinel › Configuration › Analytics; in the new navigation <Flag k="PREVIEW" />{" "}
          Investigation &amp; response › Detection › Analytics. From Advanced Hunting, <i>Create detection rule</i> opens the custom
          detection wizard; its <i>Create analytics rule</i> button switches to the analytics rule wizard. <Cite ids={[29, 6]} />
        </li>
        <li>
          Your query has to return a <code>TimeGenerated</code> column. <Cite ids={[29]} />
        </li>
        <li>
          Keep incident creation turned on if you want incidents and incident-trigger automation. <Cite ids={[29]} />
        </li>
        <li>
          The setting “Re-open closed matching incidents” isn't available in the Defender portal. <Cite ids={[29]} />
        </li>
        <li>
          Sentinel in the Azure portal retires after 31 March 2027; Sentinel and its analytics rules stay, in the Defender portal.{" "}
          <Flag k="VERIFY" /> <Cite ids={[15, 47]} />
        </li>
      </ul>

      <H2 anchor="matrix">Capability matrix</H2>
      <p>
        <i>Planned</i> means on Microsoft's list, with no date. <i>No</i> means no equivalent announced: tune the query or use automation
        instead. <Cite ids={[1]} />
      </p>
      <Matrix />

      <Callout kind="diff" title="Docs disagree">
        <p>
          The comparison table (May 2026) is older than several feature pages. Where they differ, the matrix follows the newer page and
          marks the row “Docs disagree”. Re-check sources S1, S2, S4 and S5 before a migration. <Cite ids={[1, 2, 4, 5]} />
        </p>
      </Callout>

      <SourceList ids={[1, 2, 4, 5, 6, 11, 13, 15, 17, 19, 20, 22, 26, 27, 28, 29, 30, 46, 47, 48, ...capSources]} />
    </div>
  );
}
