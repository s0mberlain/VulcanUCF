import { WIKI } from "../../lib/socWiki/data";
import { anchorId } from "../../lib/socWiki/links";
import { Callout, Cite, Eng, Flag, H2, Rich, SourceList, WikiLink } from "./parts";

/** When to use automation: native actions, automation rules, playbooks and the routes between them. */
export default function AutomationTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">
        Automation works in three layers: the rule detects, an <b>automation rule</b> decides what happens next, and a <b>playbook</b>{" "}
        (an Azure Logic App) acts outside Sentinel, for example sending email or calling an API. A custom detection can also act by itself
        with native response actions. <Cite ids={[27]} />
      </p>

      <div className="sw-layers">
        <div>
          <p className="sw-k">1 · Detect</p>
          <p>
            <Eng e="ar" /> Analytics rule or <Eng e="cd" /> custom detection raises an alert, which lands in an incident.
          </p>
        </div>
        <div>
          <p className="sw-k">2 · Decide</p>
          <p>
            Automation rule: triggers when an incident is created or updated, or when an alert is created. Runs built-in actions or{" "}
            <i>Run playbook</i>.
          </p>
        </div>
        <div>
          <p className="sw-k">3 · Act</p>
          <p>Playbook (Logic App): acts outside Sentinel, such as sending email or calling an API.</p>
        </div>
      </div>
      <p className="muted small">
        Side note: incident triggers also run on Defender XDR incidents, custom detections included. Filter those by product, severity or
        tags, not by rule name. <Cite ids={[28, 48]} />
      </p>

      <H2 anchor="recipes">Which automation do you need?</H2>
      <p>Find what should happen when the rule fires. The recipe number leads to the steps below.</p>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">You need</th>
              <th scope="col">Route</th>
              <th scope="col">Recipe</th>
              <th scope="col">Watch out</th>
            </tr>
          </thead>
          <tbody>
            {WIKI.routes.map((r) => (
              <tr key={r.id}>
                <td>
                  {r.need}
                  {r.flags?.map((f) => (
                    <span key={f}>
                      {" "}
                      <Flag k={f} />
                    </span>
                  ))}
                </td>
                <td>{r.route}</td>
                <td>
                  <WikiLink to={"#" + r.recipe.toLowerCase()}>{r.recipe}</WikiLink>
                </td>
                <td>
                  <ul className="sw-tight">
                    {r.caveats.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>{" "}
                  <Cite ids={r.sources} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Callout kind="good" title="Rule of thumb">
        <ul>
          <li>
            A Logic App tied to one specific detection → <Eng e="ar" /> <b>analytics rule</b>.
          </li>
          <li>
            Native XDR remediation (isolate device, disable user), NRT without a limit on rule count, or joining XDR and Sentinel data
            without ingesting the XDR side → <Eng e="cd" /> <b>custom detection</b>.
          </li>
          <li>
            Need both → <b>a custom detection plus a broad incident-trigger rule</b>, with the branching inside the Logic App (R4).
          </li>
        </ul>
      </Callout>

      <H2 anchor="response-actions">Native response actions (custom detections)</H2>
      <p>
        When a custom detection that uses Defender data fires, it can act by itself: no automation rule, no playbook. Each action needs
        specific columns in the query results. <Cite ids={[2]} />
      </p>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Entity</th>
              <th scope="col">Actions</th>
              <th scope="col">The query must return</th>
              <th scope="col">Notes</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Devices</td>
              <td>Isolate device · Collect investigation package · Run antivirus scan · Initiate investigation · Restrict app execution</td>
              <td>
                <code>DeviceId</code>
              </td>
              <td>Only devices inside the rule's device scope. Editing the rule needs permissions for every device in that scope</td>
            </tr>
            <tr>
              <td>Files</td>
              <td>Allow/Block file · Quarantine file</td>
              <td>
                Quarantine: a <code>SHA1</code> or <code>SHA256</code> column
              </td>
              <td>Allow/Block needs Remediate permissions for files and applies to the device groups you choose, not to single devices</td>
            </tr>
            <tr>
              <td>Users</td>
              <td>Mark user as compromised · Disable user · Reset user authentication</td>
              <td>
                Disable and reset: a SID column such as <code>AccountSid</code>
              </td>
              <td>
                “Mark as compromised” raises the user's Entra ID risk level to high. “Force password reset” is now Reset user authentication for
                Entra ID users
              </td>
            </tr>
            <tr>
              <td>Email</td>
              <td>Move to Junk, Inbox or Deleted items · Soft or hard delete</td>
              <td>
                <code>NetworkMessageId</code> and <code>RecipientEmailAddress</code>
              </td>
              <td>These act on the message itself. They don't send notifications</td>
            </tr>
          </tbody>
        </table>
      </div>
      <ul>
        <li>
          <b>Defender data only, as documented.</b> Rules on Sentinel-only data aren't covered: treat them as having no actions.{" "}
          <Cite ids={[2]} />
        </li>
        <li>
          <b>Return identity columns:</b> <code>AccountObjectId</code> and the SID columns. User actions depend on them. <Cite ids={[2]} />
        </li>
        <li>
          <b>No notification emails:</b> response-action email notifications don't support custom detections that contain response
          actions. <Cite ids={[31]} />
        </li>
        <li>
          <b>Where to see what ran:</b> rule details › Triggered actions. <Cite ids={[3]} />
        </li>
        <li>
          <b>Analytics rules can't act themselves.</b> They need a playbook run by an automation rule, for example a Logic App that calls
          Defender for Endpoint to isolate the device. <Cite ids={[1, 27]} />
        </li>
      </ul>
      <Callout kind="warn" title="Watch out">
        <p>
          Automatic isolation cuts a machine off the network the moment the rule fires. Pilot the rule as alert-only first, and leave
          isolation off for servers where an outage would cost more than the risk.
        </p>
      </Callout>

      <H2 anchor="triggers">Triggers in the Defender portal</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Trigger</th>
              <th scope="col">Fires for</th>
              <th scope="col">Conditions</th>
              <th scope="col">Typical use</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>When incident is created</td>
              <td>Every incident in the Defender portal: Sentinel and Defender XDR, custom detections included</td>
              <td>Analytic rule name (analytics rules only), alert product names, severity, tags, title…</td>
              <td>
                Email or playbook per analytics rule; broad automation for custom detections <Cite ids={[28, 48]} />
              </td>
            </tr>
            <tr>
              <td>When incident is updated</td>
              <td>Same</td>
              <td>Status, Severity, Owner, Tactics, Tag, Alerts (added), Comments</td>
              <td>
                Catch alerts merged into existing incidents <Cite ids={[25, 28]} />
              </td>
            </tr>
            <tr>
              <td>When alert is created</td>
              <td>Only Microsoft Sentinel alerts (scheduled and NRT analytics rules)</td>
              <td>Only which analytics rule raised the alert</td>
              <td>
                One playbook run per alert; alert-only rules <Cite ids={[27, 48]} />
              </td>
            </tr>
            <tr>
              <td>
                Enhanced: When alert is created / When case is created / When case is updated <Flag k="PREVIEW" />
              </td>
              <td>Alerts from Sentinel, Defender and XDR</td>
              <td>Alert title, severity, provider and other attributes</td>
              <td>
                Generated (Python) playbooks; updating alerts <Cite ids={[25, 26]} />
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <H2 anchor="behaviour">Defender-portal behaviour to know</H2>
      <ul>
        <li>
          <b>Incident triggers see every incident.</b> Microsoft recommends conditions on the analytics rule name, not the incident title.{" "}
          <Cite ids={[28]} />
        </li>
        <li>
          <b>Titles change.</b> Defender's correlation engine renames incidents. A “title contains X” condition then stops matching, and you
          get no error. <Cite ids={[28, 48]} />
        </li>
        <li>
          <b>Merged incidents.</b> Defender may add your rule's alert to an incident that already exists, and then “When incident is
          created” doesn't fire. Add a second rule on “When incident is updated” with the condition Alerts (added), exclude the analytics
          rule from correlation, or use the alert trigger. <Cite ids={[28, 16]} />
        </li>
        <li>
          <b>Timing.</b> Allow up to about 10 minutes between incident creation and the automation rule running. <Cite ids={[28]} />
        </li>
        <li>
          <b>Custom detections can't be named</b> in an automation-rule condition yet: the Analytic rule name condition lists analytics
          rules only. Filter by product, severity or similar fields, or inside the Logic App (R4). <Cite ids={[1, 4]} />
        </li>
        <li>
          <b>Without a Sentinel workspace</b> there are no automation rules or playbooks. Response comes from Defender's automated
          investigation (AIR) and the actions built into custom detections. <Cite ids={[28, 48]} />
        </li>
      </ul>

      <H2 anchor="recipe-steps">Recipes step by step</H2>
      <section className="sw-recipe" id={anchorId("r1")}>
        <h3>
          R1. Analytics rule → email or playbook per incident <Eng e="ar" />
        </h3>
        <ol>
          <li>
            <b>Playbook:</b> a Logic App with the <i>Microsoft Sentinel incident</i> trigger, then Office 365 Outlook <i>Send an email (V2)</i>.
            Or a Content hub template: <i>Send-basic-email</i>, or <i>Send-Incident-Email-XDRPortal</i> with Defender-portal links.{" "}
            <Cite ids={[44]} />
          </li>
          <li>
            <b>Automation rule:</b> Microsoft Sentinel › Configuration › Automation › Create: trigger <i>When incident is created</i>, condition{" "}
            <i>Analytic rule name</i> › Contains › your rule, action <i>Run playbook</i>. Shortcut: the analytics rule wizard's{" "}
            <i>Automated response</i> › <i>+ Add new</i>.
          </li>
          <li>
            <b>Merged incidents:</b> add a twin rule on <i>When incident is updated</i> with Alerts (added) and the same rule-name condition,
            or exclude the rule from correlation.
          </li>
          <li>
            <b>Permissions:</b> if the playbook is greyed out, give Sentinel the Automation Contributor role on the playbook's resource group.
          </li>
          <li>
            <b>Test:</b> make the rule fire, then check the Logic App run history and the inbox.
          </li>
        </ol>
        <p className="muted small">
          <Cite ids={[27, 28, 47]} />
        </p>
      </section>

      <section className="sw-recipe" id={anchorId("r2")}>
        <h3>
          R2. Analytics rule → one playbook run per alert <Eng e="ar" />
        </h3>
        <ul>
          <li>
            Automation rule: <i>When alert is created</i> → select the analytics rule → <i>Run playbook</i>. Your existing alert-trigger
            playbook works unchanged.
          </li>
          <li>Fires only for alerts from Sentinel scheduled or NRT rules; the only condition is which analytics rule raised the alert.</li>
          <li>Use it when the rule doesn't create incidents, or when you want one email per alert. It also avoids the merged-incident problem.</li>
        </ul>
        <p className="muted small">
          <Cite ids={[27, 47]} />
        </p>
      </section>

      <section className="sw-recipe" id={anchorId("r3")}>
        <h3>
          R3. Custom detection → native response action <Eng e="cd" />
        </h3>
        <ul>
          <li>
            Tick the actions in the custom detection wizard's automated actions step. That's the whole setup: no automation rule, no Logic App.
          </li>
          <li>Make sure the query returns the columns each action needs (table above). Pilot as alert-only first.</li>
        </ul>
        <p className="muted small">
          <Cite ids={[2]} />
        </p>
      </section>

      <section className="sw-recipe" id={anchorId("r4")}>
        <h3>
          R4. Custom detection → Logic App, for example email <Eng e="cd" />
        </h3>
        <p>
          The custom detection wizard has no automation-rule step, and conditions can't name a custom detection yet. So the automation rule
          stays broad, and the filtering moves into the Logic App. <Cite ids={[1, 4]} />
        </p>
        <ol>
          <li>
            <b>Naming:</b> give each custom detection a fixed alert-title prefix, for example <code>[CD-Phish-01]</code>. Match on the alert
            title, never the incident title: Defender renames incidents as it correlates.
          </li>
          <li>
            <b>Automation rule A:</b> <i>When incident is created</i>, no conditions (or product and severity), action <i>Run playbook</i> ›
            your incident-trigger Logic App.
          </li>
          <li>
            <b>Automation rule B:</b> same playbook, <i>When incident is updated</i>, condition Alerts (added). Defender can add the alert to
            an incident that already exists, and then rule A never fires.
          </li>
          <li>
            <b>Logic App:</b> loop through <code>Alerts</code>. If <i>Alert display name</i> contains your prefix, send the email, then tag
            the incident (for example <code>cd-mailed</code>) so it doesn't mail twice. Otherwise end the run.
          </li>
          <li>
            <b>Expect a delay</b> of up to about 10 minutes after the incident appears.
          </li>
        </ol>
        <p className="muted small">
          <Cite ids={[28, 48]} />
        </p>
      </section>

      <section className="sw-recipe" id={anchorId("r5")}>
        <h3>
          R5. Custom detections → email, no code <Eng e="cd" />
        </h3>
        <ul>
          <li>
            Settings › Microsoft Defender XDR › Incident email notifications › Add item. Select the detection source (community answers say
            “Custom detection(s)” is listed) and a severity per source, then add recipients and send a test email. <Flag k="COMMUNITY" />{" "}
            <Cite ids={[30, 32]} />
          </li>
          <li>
            <b>Limit:</b> it filters by detection source, not by rule. Every custom detection at that severity mails the same list.
          </li>
          <li>
            The same page sends an email for every incident: filter by service source, detection source, severity or device group. New
            recipients only get incidents created after they're added. It needs <i>Manage security settings</i>, or Security Administrator
            under basic permissions. <Cite ids={[30]} />
          </li>
        </ul>
      </section>

      <section className="sw-recipe" id={anchorId("r6")}>
        <h3>
          R6. Defender XDR alert → generated playbook <Flag k="PREVIEW" />
        </h3>
        <ul>
          <li>
            An enhanced automation rule: <i>When alert is created</i>, conditions on alert title, severity, provider or other attributes, and
            the action <i>Run generated playbook</i> or update the alert. One action per rule; at most 500 active automation rules per tenant.{" "}
            <Cite ids={[25, 26]} />
          </li>
          <li>
            Generated playbooks are Python, not Logic Apps, written with an AI coding agent in the Defender portal. New ones stay disabled until
            you validate, save and enable them. <Cite ids={[26]} />
          </li>
          <li>
            Needs a Sentinel workspace onboarded to the Defender portal and a Microsoft Graph integration profile with{" "}
            <code>SecurityAlert.Read.All</code>, admin-consented. Roles: Automation Playbooks (Read and Write) in Defender unified RBAC, and
            Microsoft Sentinel Contributor for the rules; they can take up to two hours to apply. <Cite ids={[26]} />
          </li>
        </ul>
        <Callout kind="diff" title="Docs disagree">
          <p>
            Can an enhanced rule target one custom detection by name? A community write-up says yes; the Microsoft pages checked on 3 Dec
            2026 list only title, severity, provider and other attributes. Until you confirm it in your tenant, filter on the alert title.{" "}
            <Flag k="VERIFY" /> <Flag k="COMMUNITY" /> <Cite ids={[33, 25, 26]} />
          </p>
        </Callout>
      </section>

      <H2 anchor="classic">Leftover classic automation</H2>
      <p>
        An analytics rule can no longer start a playbook by itself: playbooks still listed under <b>Alert automation (classic)</b> on a
        rule's Automated response tab stopped running on 15 March 2026. Automation rules, with all three triggers, and playbooks themselves
        still work. <Cite ids={[46, 17]} />
      </p>
      <ol>
        <li>
          <b>Find them:</b> on the rule's Automated response tab, automation rules (top half) keep working; anything under Alert automation
          (classic) (bottom half) doesn't. In bulk: Microsoft's <i>sentinel-classic-automation-detection</i> Logic App in the Sentinel GitHub
          community solutions. <Cite ids={[47, 17, 44]} />
        </li>
        <li>
          <b>Fix them:</b> Automated response › <i>+ Add new</i> automation rule › select the playbook › Apply › remove it from Alert
          automation (classic) › save. The playbook doesn't change (R2). <Cite ids={[47]} />
        </li>
        <li>
          <b>Check:</b> the Logic App's run history shows runs again.
        </li>
      </ol>

      <H2 anchor="permissions">Permissions and cost</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Need</th>
              <th scope="col">Role</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Automation rules can run your playbooks at all</td>
              <td>
                Sentinel needs Automation Contributor on the playbook's resource group (Settings › Playbook permissions). Without it the playbook
                is missing, greyed out or doesn't run. <Cite ids={[27]} />
              </td>
            </tr>
            <tr>
              <td>Attach a playbook to an automation rule</td>
              <td>
                Microsoft Sentinel Contributor <Cite ids={[47]} />
              </td>
            </tr>
            <tr>
              <td>Create or edit playbooks</td>
              <td>
                Logic App Contributor <Cite ids={[47]} />
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p>
        <Rich text="Playbooks run on Logic Apps, so Logic Apps pricing applies; a Consumption-plan Logic App costs nothing while it isn't running. Email from a service account or a shared mailbox, to a SOC distribution list such as `soc-alerts@contoso.com`. Links to the Azure portal stop working after 31 March 2027." />
      </p>

      <SourceList ids={[1, 2, 3, 4, 16, 17, 25, 26, 27, 28, 30, 31, 32, 33, 44, 46, 47, 48, ...WIKI.routes.flatMap((r) => r.sources)]} />
    </div>
  );
}
