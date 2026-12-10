import type { ReactNode } from "react";
import { anchorId } from "../../lib/socWiki/links";
import { Callout, Cite, Flag, H2, SourceList } from "./parts";

function Recipe({ id, title, children }: { id: string; title: ReactNode; children: ReactNode }) {
  return (
    <section className="sw-recipe" id={anchorId(id)}>
      <h3>{title}</h3>
      {children}
    </section>
  );
}

/** Automation for custom detections: native actions, Logic Apps, email. */
export default function AutomationTab() {
  return (
    <div className="sw-doc">
      <p className="sw-lead">
        A custom detection can act by itself with native response actions. Anything else runs through a broad automation rule and a playbook
        (Logic App), or Defender's email notifications.
      </p>

      <H2 anchor="actions">Native response actions</H2>
      <div className="sw-table-wrap">
        <table className="table sw-table">
          <thead>
            <tr>
              <th scope="col">Entity</th>
              <th scope="col">Actions</th>
              <th scope="col">The query must return</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Device</td>
              <td>Isolate · Collect investigation package · Antivirus scan · Investigate · Restrict app execution</td>
              <td>
                <code>DeviceId</code> (devices in the rule's scope only)
              </td>
            </tr>
            <tr>
              <td>File</td>
              <td>Quarantine · Allow/Block</td>
              <td>
                <code>SHA1</code> or <code>SHA256</code>
              </td>
            </tr>
            <tr>
              <td>User</td>
              <td>Disable · Reset authentication · Mark as compromised</td>
              <td>
                Disable and reset: a SID column such as <code>AccountSid</code>. Also return <code>AccountObjectId</code>
              </td>
            </tr>
            <tr>
              <td>Email</td>
              <td>Move to Junk, Inbox or Deleted items · Soft or hard delete</td>
              <td>
                <code>NetworkMessageId</code> and <code>RecipientEmailAddress</code>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <ul>
        <li>
          Documented for Defender data only: treat rules on Sentinel-only data as having none. <Cite ids={[2]} />
        </li>
        <li>
          No notification email when an action runs. <Cite ids={[31]} />
        </li>
        <li>
          What ran: rule details › Triggered actions. <Cite ids={[3]} />
        </li>
      </ul>
      <Callout kind="warn" title="Watch out">
        <p>Isolation cuts the device off the moment the rule fires. Pilot without actions first; leave it off for servers where an outage costs more than the risk.</p>
      </Callout>

      <H2 anchor="recipes">Recipes</H2>
      <Recipe id="native" title="Contain with native actions">
        <p>
          Tick the actions in the custom detection wizard's automated actions step. No automation rule, no playbook. <Cite ids={[2]} />
        </p>
      </Recipe>

      <Recipe id="logicapp" title="Logic App or email for one rule">
        <p>
          Automation-rule conditions can't name a custom detection yet, so the rule stays broad and the Logic App filters. <Cite ids={[1, 4]} />
        </p>
        <ol>
          <li>
            Give the detection a fixed alert-title prefix, such as <code>[CD-Phish-01]</code>.
          </li>
          <li>
            Automation rule A: <i>When incident is created</i> → <i>Run playbook</i>.
          </li>
          <li>
            Automation rule B: <i>When incident is updated</i> · Alerts (added) → same playbook.
          </li>
          <li>
            Logic App: loop through <code>Alerts</code>; act only when the alert title has the prefix, then tag the incident so it runs once.
          </li>
        </ol>
        <p className="muted small">
          Allow up to about 10 minutes. <Cite ids={[28, 48]} />
        </p>
      </Recipe>

      <Recipe id="email" title={<>Email, no code <Flag k="COMMUNITY" /></>}>
        <p>
          Settings › Microsoft Defender XDR › Incident email notifications › Add item. Pick detection source Custom detection and a severity,
          add recipients, send a test. It filters by source and severity, not by rule. New recipients only get new incidents. <Cite ids={[30, 32]} />
        </p>
      </Recipe>

      <Recipe id="per-alert" title={<>Playbook per alert <Flag k="PREVIEW" /></>}>
        <p>
          Enhanced automation rule: <i>When alert is created</i>, conditions on alert title, severity or provider, action{" "}
          <i>Run generated playbook</i> (Python, not a Logic App). Needs a Microsoft Graph integration profile with{" "}
          <code>SecurityAlert.Read.All</code>. <Cite ids={[25, 26]} />
        </p>
      </Recipe>

      <H2 anchor="behaviour">Good to know</H2>
      <ul>
        <li>
          <b>Match the alert title,</b> never the incident title: Defender renames incidents as it correlates. <Cite ids={[28, 48]} />
        </li>
        <li>
          <b>Merged incidents:</b> if the alert joins an existing incident, <i>When incident is created</i> doesn't fire. Rule B catches it.{" "}
          <Cite ids={[28, 16]} />
        </li>
        <li>
          <b>The classic alert trigger</b> fires only for Sentinel alerts: alert-trigger playbooks never see custom detection alerts.{" "}
          <Cite ids={[27, 48]} />
        </li>
        <li>
          <b>No Sentinel workspace,</b> no automation rules or playbooks: response comes from automated investigation and the rule's own
          actions. <Cite ids={[28, 48]} />
        </li>
        <li>
          <b>Permissions:</b> Sentinel needs Automation Contributor on the playbook's resource group; Microsoft Sentinel Contributor attaches
          playbooks; Logic App Contributor edits them. <Cite ids={[27, 47]} />
        </li>
      </ul>

      <H2 anchor="classic">Leftover classic automation</H2>
      <p>
        Playbooks under <b>Alert automation (classic)</b> on a rule's Automated response tab stopped on 15 March 2026. To fix one: Automated
        response › <i>+ Add new</i> automation rule › select the playbook › remove it from the classic list › save. The playbook doesn't
        change. In bulk, find them with Microsoft's <i>sentinel-classic-automation-detection</i> Logic App. <Cite ids={[46, 17, 47, 44]} />
      </p>

      <SourceList ids={[1, 2, 3, 4, 16, 17, 25, 26, 27, 28, 30, 31, 32, 44, 46, 47, 48]} />
    </div>
  );
}
