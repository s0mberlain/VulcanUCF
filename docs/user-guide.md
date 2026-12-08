# Vulcan UCF user guide

This guide explains how to work with Vulcan UCF day to day: the concepts behind the screens and
the main workflows, step by step. It is written for SOC analysts, detection engineers, purple team
members and the people who report on the SOC.

Installation, configuration, operations and the API are covered in the [README](../README.md).
All screenshots use generated demo data with made-up names.

## Contents

1. [Concepts](#1-concepts)
   - [The use case framework: L1, L2 and L3](#the-use-case-framework-l1-l2-and-l3)
   - [Metrics and scores](#metrics-and-scores)
   - [Lifecycle and definition of done](#lifecycle-and-definition-of-done)
   - [Verification](#verification)
   - [Reference lists](#reference-lists)
   - [Business and compliance drivers](#business-and-compliance-drivers)
   - [Roles](#roles)
   - [Glossary](#glossary)
2. [Finding your way around](#2-finding-your-way-around)
3. [Use cases and rules](#3-use-cases-and-rules)
   - [Browse and filter the catalogue](#browse-and-filter-the-catalogue)
   - [Create a use case or rule](#create-a-use-case-or-rule)
   - [Maintain a rule](#maintain-a-rule)
   - [Change the status of a use case](#change-the-status-of-a-use-case)
   - [Keep the rule configuration under version control](#keep-the-rule-configuration-under-version-control)
   - [Verify a rule](#verify-a-rule)
   - [Verify log sources](#verify-log-sources)
   - [Data components of log sources](#data-components-of-log-sources)
   - [Use case suggestions](#use-case-suggestions)
   - [Link drivers](#link-drivers)
   - [Edit several use cases at once](#edit-several-use-cases-at-once)
   - [Track work with tasks](#track-work-with-tasks)
4. [Priorities](#4-priorities)
5. [Threat modelling with business owners](#5-threat-modelling-with-business-owners)
   - [Add a system](#add-a-system)
   - [Run the interview](#run-the-interview)
   - [Use case details](#use-case-details)
   - [Complete, confirm and repeat](#complete-confirm-and-repeat)
   - [Work on detection requests](#work-on-detection-requests)
6. [Purple team tests](#6-purple-team-tests)
   - [Plan a campaign](#plan-a-campaign)
   - [Run tests in rounds](#run-tests-in-rounds)
   - [Close the campaign](#close-the-campaign)
   - [Quick tests](#quick-tests)
   - [Findings](#findings)
   - [Test library](#test-library)
7. [Output metrics](#7-output-metrics)
8. [ATT&CK coverage](#8-attck-coverage)
9. [History, trends and reports](#9-history-trends-and-reports)
10. [Import, export and git](#10-import-export-and-git)
11. [Settings](#11-settings)
12. [Your account and language](#12-your-account-and-language)
13. [Common questions](#13-common-questions)

---

## 1. Concepts

### The use case framework: L1, L2 and L3

Vulcan UCF implements the FI-ISAC **MaGMa Use Case Framework**. A use case describes something the
SOC wants to detect, on three levels:

| Level | What it is | Example code | Example |
|---|---|---|---|
| **L1** | A broad category, mostly an attack phase or business threat | `AO` | Action on Objectives |
| **L2** | A threat scenario within that category | `AO-ACC` | Account breached |
| **L3** | A detection rule that implements the scenario in the SIEM | `AO-ACC-01` | Detect Unauthorized Usage of Valid Accounts |

The code of a child always starts with the code of its parent, so `AO-ACC-01` belongs to `AO-ACC`,
which belongs to `AO`. L1 and L2 describe the *why* (purpose, threat actors, risk, drivers); L3
rules carry the *how* (metrics, data sources, ATT&CK techniques, SIEM configuration).

On first start the app is filled with the default MaGMa catalogue. You can extend it with your own
L1, L2 and L3 use cases. An L1 can be marked as **not applicable** to your organisation: it is
then left out of every score, together with all its L2 use cases and rules.

### Metrics and scores

Each L3 rule is rated with three values between 0 and 100 %:

| Metric | Question it answers |
|---|---|
| **Effectiveness** | How well does the rule detect the threat if it runs everywhere? |
| **Implementation** | How far is the rule built, tuned and running? |
| **Coverage** | Which share of the in-scope estate sends the logs the rule needs? |

From these the app derives:

- **Weight** = effectiveness × implementation × coverage. This is how much detection the rule
  really delivers today.
- **Potential** = effectiveness − weight. This is how much it could still gain.

Only rules in status *Operational* or *Maintenance* with all three metrics set are scored. The
dashboard combines them into these key figures:

| Figure | Meaning |
|---|---|
| **SOC detection score** | Average weight per L1, averaged over the applicable L1 use cases. Empty L2 use cases are left out and shown as detection gaps |
| **Catalogue coverage** | The same average, but an L2 without scored rules counts as 0. One perfect rule in one of ten L2s gives a 100 % SOC score but 10 % catalogue coverage |
| **Framework completeness** | Share of L2 use cases that have scored rules |
| **Verification health** | Share of operational rules verified in time |
| **Assessment coverage** | Share of active rules that have all three metrics |
| **Growth potential** | Average effectiveness − weight (lower is better) |

Figures are rated *Good* from 70 %, *Fair* from 40 % and *Poor* below (mirrored for figures where
lower is better).

### Lifecycle and definition of done

Every L2 use case and L3 rule has a lifecycle status:

| Status | Meaning |
|---|---|
| **Onboarding** | Being built. New rules start here |
| **Operational** | Live and expected to work |
| **Maintenance** | Live, but being tuned or reworked |
| **Offloading** | Being phased out |
| **Retired** | No longer in use |

Any status can follow any other, with two rules:

- A use case only becomes *Operational* when its **definition of done** is complete: log sources
  deliver data, scope implemented, incident response documented, roles documented, rules
  implemented, tested and documented. An admin can skip the check; that is recorded.
- A *Retired* use case goes back to *Onboarding* first. Going back to onboarding empties the
  checklist, so the way to *Operational* needs a fresh checklist.

Every status change is written to the **change log** with a change driver and a note (see
[Change the status of a use case](#change-the-status-of-a-use-case)).

### Verification

Operational and maintenance rules must be re-tested regularly: by default every 180 days, or the
interval set on the rule. A rule that was never verified, or whose last verification is older than
its interval, is **overdue**. A check that found issues does not count as a verification until a
later check is OK.

A verification is recorded by hand with **Record check**, or automatically by a successful purple
team test (see [Purple team tests](#6-purple-team-tests)).

### Reference lists

*Settings → Reference lists* holds the pick lists that use cases and rules share:

- **Threat actors**, assigned to L2 use cases
- **Detection technologies** and **scopes** (for example *All users* or *Wireless networks*),
  assigned to L3 rules

**Log sources**, also assigned to L3 rules, have their own page under **Build → Log sources**:
**New log source** adds one, and the details of a log source offer **Rename** and **Delete**.
Renaming updates every rule; a log source that is still in use is only deleted after the list of
rules that use it was shown and confirmed.

Each entry shows which use cases and rules use it. Renaming an entry updates every rule; deleting
an entry that is in use asks first and removes it everywhere. Scopes matter for purple team
tests: a rule counts as verified by tests only when every one of its scopes is covered.

### Business and compliance drivers

Drivers explain *why* the SOC monitors a threat:

- **Business drivers**, such as protecting online payments
- **Compliance drivers**: requirements grouped by a compliance source, for example DORA, NIS2 or an
  internal policy

Drivers are linked to L2 use cases. The L3 rules and the L1 of that L2 inherit them (read-only).
**Driver coverage** is the average weight of the linked L2 use cases, where an L2 without scored
rules counts as 0. A driver without any linked use case is a *gap*; one below 30 % has *low
coverage*.

### Glossary

Some words sound alike but mean different things:

| Term | Meaning |
|---|---|
| **Check** | Recording by hand that a rule or log source still works (*Record check*). Due again after its interval |
| **Test** | A purple team test: the red team runs an attack, the blue team records whether it was detected. A successful test also counts as a check |
| **Due checks** | Rules and log sources whose check failed, is overdue or is due soon (*Verify → Due checks*) |
| **Findings** | Tests where the attack was only logged or not detected (*Verify → Findings*) |
| **Coverage gaps** | High-risk ATT&CK techniques without a use case (*Plan → ATT&CK coverage*) |
| **Driver gaps** | Business or compliance drivers without a linked use case (*Plan → Priorities*) |
| **Uncovered threats** | Threats of a system from the interview that no use case addresses (*Plan → Threat modelling*) |

### Roles

| Role | Can |
|---|---|
| **Admin** | Everything, including users, settings, the STRIDE mapping and deletes |
| **Analyst** | Read and change use cases, rules, drivers, reference lists, systems, interviews and tests (blue team) |
| **Auditor** | Read everything, including the audit log; change nothing |
| **Red team** | Only the purple team campaigns they are assigned to; record how tests were executed. These are local accounts with an end date |

Buttons you are not allowed to use are hidden or disabled, and read-only pages say so.

---

## 2. Finding your way around

The sidebar follows the use case cycle: plan what to detect, build it, verify it works and measure
the result.

| Group | Pages |
|---|---|
| *(top)* | Home, My work |
| **Plan** | Threat modelling, Priorities, ATT&CK coverage (Matrix, Suggestions, Coverage gaps) |
| **Build** | Use cases, Detection requests, Log sources |
| **Verify** | Due checks (rules and log sources), Campaigns (with the tabs Quick tests and Test library), Findings |
| **Measure** | Output metrics, History & trends, Reports & exports |
| **Settings** *(bottom)* | One page with sections: SIEM name of rules, MITRE ATT&CK data, verification intervals, evidence storage, Business drivers, STRIDE mapping, Reference lists, Import / Export, Integrations, Users, Single sign-on, Audit log. Each role sees only the sections it may open |

If the window is lower than the menu, the menu scrolls and keeps the current page in view.
Addresses from before December 2026 (such as `/drivers` or `/admin/users`) still work and lead to
the new place.

Badges next to an entry count what needs work, for example overdue verifications, open detection
requests or the open items under *My work*.

**Home** is the starting point. It shows the key figures, a **Needs attention** list
(overdue verifications, open detection requests, uncovered threats in systems, interviews that are due,
open findings from tests, log sources that are overdue or failed their check, overdue tasks and
tasks assigned to you), detection per L1 use case, upcoming verifications, recent configuration
commits and the coverage per business driver and compliance source.

![Home](screenshots/dashboard.png)

**My work** lists everything that is open in one place, most urgent first: rule and log source
checks that failed, are overdue or are due within 30 days, open tasks, open detection requests and
open findings from tests. **For me** shows the tasks assigned to you, the rules and log sources you
checked last and the log sources you own; **Team** shows all of it. Detection requests and findings
have no responsible person yet, so they appear under *Team* only. Filter by type or search; each row
has one action that leads to the page where the work is done. The badge next to *My work* counts
the items under *For me*.

---

## 3. Use cases and rules

### Browse and filter the catalogue

Open **Use cases**. There are two views:

- **Tree**: the L1 and L2 use cases on the left, the selected L2 with its details and rules on the
  right. Search finds use cases, rules and ATT&CK IDs.
- **Table**: all L3 rules in one list with status, metrics, weight, data sources and drivers.
  Filter by status, risk, business driver, compliance source or driver, ATT&CK technique, system
  or a reference entry. Filters are part of the URL, so you can bookmark or share a filtered view.

![Use cases](screenshots/use-cases.png)

The filter dropdowns and the pickers for log sources, detection technologies and scopes all work
the same way: open one and start typing to search, or start typing while the field has the focus.
Arrow keys move through the list, Enter picks the only hit, Escape clears the search and then
closes the list. In the pickers of a rule, a name that is not in the list yet can be added with
**Add “…”**.

Many values are links to a filtered view. For example, clicking a log source on a rule shows all
rules that use it, and clicking a threat actor shows all L2 use cases with that actor.

### Create a use case or rule

Analysts and admins can add to the catalogue with **New** on the *Use cases* page:

1. Choose **L1 use case**, **L2 use case** or **L3 rule**.
2. For an L1, enter a two-letter identifier and a name. For an L2, select its L1 first and enter a
   three-character suffix (for example `LAT` gives `AO-LAT`).
3. For an L3 rule, select the L2 first. The rule ID has the format `<L2>-NN`; extra identifiers may
   go before the number, for example `AO-ACC-WIN-AD-01`.
4. Click **Create**. A new rule starts in *Onboarding*; you set metrics, data sources and status on
   the rule page that opens.

On an empty L2 use case, **Add first rule** does the same. To delete an L1 or L2, open **Edit**
on it; this works only when it has no children left. A rule is deleted with **Delete rule** on its
page. Deleting a rule also deletes its
verifications, status changes and configuration history. If systems are linked to it through an
interview, the app lists them and asks first.

### Maintain a rule

Click a rule to open its page.

![Rule detail](screenshots/rule-detail.png)

The left column shows the **metrics** (with weight, potential and the target implementation),
the inherited **drivers**, **verification** and **lifecycle**. The right column holds the details
and history:

| Field | Use |
|---|---|
| **Rule name**, **Description**, **Comments** | Free text; description and comments support Markdown |
| **SIEM name** | The name the rule should have in the SIEM, built from the format set by an admin (for example `MYCORP:AO-ACC-01:Detect Unauthorized Usage of Valid Accounts`). Use **More → Copy SIEM name** to paste it into the SIEM |
| **ATT&CK techniques** | The techniques the rule detects. Drives the ATT&CK coverage page and test proposals |
| **SIEM rule IDs** | The ID or saved search name in the SIEM, separated by `;`. Links the rule to the SIEM inventory, alert counts and incident imports |
| **Log sources**, **Detection technologies**, **Scopes** | From the reference lists |
| **Risk level**, **Target implementation** | Normally inherited from the L2; set them here to override (see [Priorities](#4-priorities)) |
| **Verify every (days)** | Overrides the default re-verification interval |
| **Onboarded on** | When the rule went live |

Metrics and details are saved with **Save changes**; when nothing is left to save, the header says *All changes saved*. **More** holds *Copy SIEM name* and, for admins, *Delete rule*. Until a rule is mapped to ATT&CK, has log sources and metrics and was checked once, a **Next steps** box lists what is missing. The definition-of-done checklist, status,
verification, output metrics and configuration are saved as soon as you change them.

The lower part of the page shows the rule's **tests** (scope coverage and open gaps), **output
metrics** per month and the **configuration**.

![Rule lifecycle, output metrics and configuration](screenshots/rule-lifecycle.png)

### Change the status of a use case

Status changes always go through a dialog, so the change log stays complete:

1. On the rule page (or the L2 detail), tick the **definition of done** items that are done. Each
   item records who ticked it and when.
2. Click **Change status** in the *Lifecycle* box.
3. Choose the new status in **To**.
4. Choose a **change driver**: *Environmental* (threat landscape, business change, regulation, IT
   infrastructure), *Operational* (red / purple teaming, incident lessons learned, threat hunting,
   tuning / false positives) or *Other*.
5. Add a **note** that says what happened and why, then click **Set to …**.

![Change status dialog](screenshots/change-status.png)

If the definition of done is not complete, the dialog lists what is missing and the change to
*Operational* is blocked. Admins see an extra option to make it operational anyway, which is
recorded as *DoD skipped* in the change log.

The **Change log** below the checklist lists every status change of the use case. *History &
trends* lists the changes of all use cases, filterable by driver.

### Keep the rule configuration under version control

Each L3 rule can keep a **JSON configuration**, for example the query, thresholds and owner. It
works like git without needing git:

1. Open the **Editor** tab of *Configuration (JSON)* on the rule page, or **Upload** a `.json` file.
2. Edit the text. The editor checks that it is valid JSON (an empty text means no configuration).
3. Enter a **commit message** and click **Commit**.

Every commit is immutable and gets a revision number, a short hash, the author and the date.

- **History** lists all commits. From there you can show the **Diff** to the previous version,
  download a version as `.json`, add a **Tag** (for example `prod`) or **Restore** an older
  version. Restore adds a new commit with the old content; nothing is lost.
- **Diff** compares any two versions.
- **Record check** tags the current version as `verified-<date>`.
- If someone else committed while you were editing, your commit is refused and a diff shows their
  change. Load the latest version, or merge by hand and commit on top.

When a git repository is connected, every commit is also pushed there (see
[Import, export and git](#10-import-export-and-git)). Commits that came from git carry a *from git*
badge.

### Verify a rule

To record that a rule was tested (for example by replaying logs):

1. Click **Record check** on the rule page, in the table view or on the **Verify → Due checks**
   page. The arrow next to it offers **Run quick test** instead.
2. Choose the **result**: *Works as expected* or *Issues found*.
3. Add a note and, if the test was not today, the date. Click **Save verification**.

**Verify → Due checks** has two tabs. **Rules** lists the operational and maintenance rules that
are overdue or due soon (window: next 30 or next 90 days), with verification health and the rules
whose last check failed; the figures filter the table. **Log sources** does the same for log
source checks (see below). From there you can also plan a campaign or start a quick test.

The interval is shown under **Settings → General → Verification intervals**. Red team accounts go
straight to their campaigns.

### Verify log sources

Rules only work when their logs arrive complete and unfiltered, so log sources are checked at
intervals too. Open **Verify → Due checks → Log sources**:

- The figures show how many log sources are verified in time, how many are overdue (never verified
  or past the due date), how many failed their last check and how many are due in the window.
- The table lists each log source with its owner, the last check, the due date and the state.

**Build → Log sources** is the catalogue: what each source delivers, who owns it, the rules that
use it and its ATT&CK data components. Its state links to the due checks.

![Log source verification](screenshots/log-sources.png)

To record a check, click **Record check** and set each of the four items to *OK*, *Issues* or *Not
applicable*, with a note where needed:

| Check | What to look at |
|---|---|
| **Log intake** | Events arrive in the SIEM, complete and on time |
| **Configuration** | Source and collector are configured as documented |
| **Filtering** | Filters and parsers drop nothing the rules need |
| **Responsibilities** | Owner and contacts are known and up to date |

As for rules, only a check without issues counts as verified and moves the due date. Click the name
of a log source to set its **owner** and its own **interval**, and to see the check history. Admins
set the default interval under **Settings → Log source verification**.

When a log source is overdue or its last check found issues, every rule that uses it shows a
warning on its page, and its chip is marked with ⚠ in the rule tables. Rule scores do not change.

### Data components of log sources

What a log source delivers is described with MITRE ATT&CK **data components** (such as *Process
Creation* or *User Account Authentication*). Click the name of a log source and open the **Data
components** tab:

- The components are grouped by their former ATT&CK data source and can be searched and filtered
  (*Full or Partial*, *None*, *Changed*).
- Set each component to **Full** (all needed fields on all relevant systems), **Partial** (some
  systems or fields; counts half) or **None**, with an optional note such as which systems are
  covered.
- **Start from preset…** applies the typical values of a kind of log source (Sysmon, Windows
  Security, EDR, Linux auditd, Entra ID, CloudTrail, firewall, proxy, DNS and more). It shows the
  changes first and can either only fill components that are *None* or replace all values. Every
  value stays editable.
- Changes stay in a draft until you click **Save mapping**; the change is recorded in the audit
  log. Admins and analysts can edit, the other roles can read.

The **Data components** column of the log source table shows the share of Full and Partial
components and links to the suggestions for that source (**Plan → ATT&CK coverage →
Suggestions**).

**Import DeTT&CT file** reads a DeTT&CT data source administration file (YAML). You assign each
product in the file to a log source (products with the same name are assigned already), then merge:
new values are added, identical ones skipped, and for each conflict you keep your value, take the
imported one or keep the higher one (also as a bulk choice). Data quality 3 or more counts as Full,
1 to 2.9 as Partial. Nothing is written before you click **Import**, and the import is audit-logged.
The same import is on the **Import / Export** page.

### Use case suggestions

**Plan → ATT&CK coverage → Suggestions** lists the ATT&CK techniques your log sources can see, ranked by:

score = data coverage × risk level ÷ 5 × (1 + driver boost) × 100

- *Data coverage* is the share of the data components the technique needs (for the chosen
  platforms) that a log source delivers; Partial counts half.
- The *risk level* comes from the L2 use case the technique is mapped to: the L2 use case of an
  existing rule with that technique, otherwise the closest L2 use case by tactic (shown as
  *Unmapped* with the closest matches). Without a risk level, 3 is used.
- The *driver boost* is 10 % per linked business or compliance driver, at most 50 %, as on the
  Priorities page.

Techniques that already have a rule are marked **Already covered** and listed last. When the data is
there but the latest test of a rule for the technique was *Not detected* or *Logged only*, the
technique shows **Data present, detection unproven** and links to the rule.

Filter by platform (remembered in your browser; *PRE* is off by default), threat driver (by default
techniques linked to any of your drivers or threat actors) and log source. Click a technique to see
which log source delivers each component and why it is ranked there. **Create use case** opens the
new rule form with the technique, the suggested L2 use case and the log sources filled in.

The **Coverage gaps** tab lists techniques with risk 4 or more (after the driver boost) that have no rule
yet, with the missing or partial data components and which log source (an existing one raised to its
preset, or a new kind of log source) would deliver them.

### Link drivers

1. Open an L2 use case in the tree and click **Edit drivers** (or use the drivers column in the
   table view).
2. Tick the business drivers and compliance requirements that apply. Click **Save**.

The L3 rules and the L1 inherit the links. Each change is written to the audit log.

To maintain the drivers themselves, open **Settings → Business drivers**: add business drivers with
**New business driver**, compliance sources (for example *ISO 27001*) with **New compliance source**,
and their requirements with **Add requirement**. The page shows the coverage of each driver and
marks gaps. Deleting a driver that is linked asks first and lists the use cases that lose the
link.

### Edit several use cases at once

Analysts and admins can change several L2 use cases in one step from the tree:

1. Click **Select** next to the search on the *Use cases* page. Checkboxes appear in the tree.
2. Tick L2 use cases, or tick an L1 to select all its L2 use cases that are shown (search and
   filters apply).
3. Choose an action in the bar above the tree:
   - **Edit fields**: set the risk level or target implementation, and add or remove business
     drivers, compliance drivers and threat actors. Only what you change is applied; other entries
     in the lists stay.
   - **Change status**: the same change driver and note for all of them.
   - **Verify**: record one verification for all of them.
4. After saving, the dialog lists how many use cases were changed and which ones were skipped, with
   the reason.

![Edit several use cases](screenshots/bulk-edit.png)

A status change is applied only where it is allowed. A use case whose definition of done is not
complete is skipped. Admins who want to skip the definition of done do it on that use case alone.
Name and description are always edited one use case at a time.

### Track work with tasks

Tasks keep track of work on a use case or rule, such as a review, tuning or a settings change.

1. Open a rule, or an L2 use case in the tree, and click **Add task** in the *Tasks* box.
2. Choose the **kind**, enter a **title** and, if you like, a **due date**, an **assignee** and a
   description (Markdown).
3. Click **Add task**. The task shows who created it and when.

Tick the checkbox of a task to mark it as done, or untick it to reopen it. Click its title to read
the description, edit it or delete it. Only the creator or an admin can delete a task.

The **Tasks** page (*My work → All tasks*) lists the tasks of all use cases and rules. Filter by status, assignee (*Me*,
*Nobody* or a person), kind and text. The figures at the top show the open tasks, the ones
assigned to you and the overdue ones; click one to filter. Your open tasks also appear under
**My work**.

![Tasks](screenshots/tasks.png)

---

## 4. Priorities

*Priorities* answers the question "what should we improve next?".

![Priorities](screenshots/priorities.png)

1. Give each L2 use case a **risk level** from 1 to 5 (**Edit use case** on the L2). A rule
   follows its L2 unless you set its own risk level on the rule page.
2. Optionally set a **target implementation**. Without one, the risk level gives the target: by
   default 40 % for risk 1, 50 %, 60 %, 75 % and 90 % for risk 5.
3. Open **Priorities**. Active rules are sorted by

   **priority = gap to target × risk level ÷ 5 × driver boost**

   - The *gap to target* is target − implementation. A rule that meets its target has priority 0.
   - A rule without an implementation score counts its whole target as gap, so unassessed
     high-risk rules show up at the top.
   - Each driver linked to the rule's L2 raises the priority by 10 %, up to 50 %.
   - A completed threat modelling interview can raise the risk level of the rules that cover a
     system's risks (shown as *Risk … from system …*). The higher of the own and the system risk
     level is used.

The summary at the top shows how many rules are below target, the average gap, rules without a
risk level and the driver gaps. Filter by L1, minimum risk level or *only below target*.

---

## 5. Threat modelling with business owners

Threat modelling connects the use case catalogue to the business: for each important application
or platform (**system**) an analyst interviews the business owner, rates the threats with STRIDE
and checks whether the SOC can detect them. What is missing becomes a **detection request**.

### Add a system

1. Open **Threat modelling** and click **New system**.
2. Enter the name, the business owner (a contact, not a user account), department, e-mail,
   criticality (1–5), data classification, whether it is internet-facing and the **review
   interval** in months (12 by default).
3. Click **Save**.

The list shows each system's detection coverage, gaps, last interview and interview status.
**Interview due or missing** filters the systems that need an interview. A system you no longer
need can be archived: it is hidden, not counted as due and has no effect on priorities.

### Run the interview

On the system page click **Start interview**. The interview is a wizard with five steps. The step
list on the left shows where you are and what is done; click a step to go there. **Save and
continue** saves and opens the next step, **Save draft** keeps your work, and the draft can be
continued later.

While you work, the **live summary** on the right shows your progress, a small threat matrix, the
threats that apply (highest risk first), the use cases by state and the detection requests. Under
**Needs attention** it lists what is still open, such as a threat without a rating or a component
without log sources; click an entry to go there.

**1 · Interview.** Interview date, participants and notes (Markdown). Attach **evidence** such as
architecture diagrams, PDFs, images, Threat Modeling Tool files or PowerPoint presentations
(.pptx; up to 20 MB each) by drag and drop or **Add files**.

**2 · Components.** Split the system into a few **components** (for example web front end, API,
database, admin access) and choose the **log sources** each one sends to the SIEM. Proposed use
cases are checked against them. Each card shows how many of its six questions are answered and
warns when a component has no log sources yet.

![Interview: components](screenshots/interview-components.png)

**3 · Threats.** One component at a time; the step list shows each component with its answered
questions (for example 5/6). For each STRIDE category the app asks a plain question you can read
out to the business owner, for example *"Could someone pretend to be a legitimate user or system
on the web front end?"*. Answer **Yes, it applies**, **No** or **Not discussed**.

For each threat that applies:

1. Describe **what could happen**, in the owner's words.
2. Click a square in the **risk grid**: rows are likelihood (1 rare to 5 almost certain), columns
   impact (1 minor to 5 severe). The square shows the risk score (likelihood × impact, 1–25) and
   its colour; the text under it says whether the score reaches the proposal threshold. The arrow
   keys move through the grid.
3. Optionally add **further threats** linked to MITRE ATT&CK techniques, for example password
   spraying (T1110.003). They use the same risk grid.

**Next: …** opens the next component; after the last one, **Next: use cases** opens step 4.
**Mark n undecided as "does not apply"** answers the rest of a component in one click.

![Interview: threats of one component](screenshots/threat-modelling.png)

**4 · Use cases.** The app proposes use cases for every threat:

- A STRIDE threat with a risk score at or above the **proposal threshold** (8 by default) proposes
  the L2 use cases mapped to its category in the [STRIDE mapping](#11-administration).
- A custom ATT&CK threat proposes the L2 use cases whose rules cover one of its techniques.
- With the log source filter on, use cases whose active rules need log sources the component
  does not deliver are **held back** and listed separately.

You can add use cases (a whole L2 or a single rule) with **Add use case** and remove proposals with a
reason. The **risk / coverage matrix** shows each component × threat as *Covered*, *Partly
covered*, *Gap* or *Below threshold*; click a cell to jump to the risk. Switch between **By risk**
and **By use case**. A cell with ↗ and a number has that many detection requests.

**Detection requests** ask the use case team for a new detection. You can add them to **any threat
that applies**, also when use cases already cover it, and a threat can have **several** requests:

1. Click **Add detection request** on the risk, or use the form under *Detection requests*.
2. Enter what the SOC should detect, choose the threat (STRIDE or one of your ATT&CK threats) and,
   optionally, describe why.
3. Click **Save**. Requests can be edited or removed until the interview is completed.

The description is **Markdown**: bold, lists, links and `code`. Put queries, log samples or
indicators between two lines of three backticks to show them as a **code block**; add the language
after the first backticks (for example `` ```kql `` or `` ```spl ``) to label it. *Preview* shows
the result while you write. Code blocks get a **Copy** button wherever the request is shown and
are printed unchanged in the interview PDF.

Click **Details** next to a use case to open its [details](#use-case-details).

**5 · Overview and complete.** Check the result before you complete the interview. Three tabs show
it from different sides:

- **Matrix**: the threat matrix with all risks, and a risk map that shows where the rated
  threats sit on the likelihood × impact grid.
- **Use case board**: every accepted use case with the threats it should detect, in columns by what
  the use case team has to do next: *Detects today*, *Log sources missing* and *No active rule*.
  The last column lists the **detection requests** per threat and any gap without a request.
- **Threat list**: every threat in one table with its score, coverage, use cases and requests.

![Overview: use case board](screenshots/use-case-board.png)

<a id="use-case-details"></a>**Use case details.** Click a use case on the board, in the threat list
or **Details** in step 4 to open a side panel with:

- what the use case detects and its state for this system (detects, log sources missing or no
  active rule), with a sentence that explains what that means;
- the threats of this interview it covers, with their risk scores;
- its rules with lifecycle status, whether they count for detection, when they were last verified
  and their log sources, each marked ✓ when the threatened components deliver it and ✗ when not;
- its MITRE ATT&CK techniques and the other systems it is linked to;
- **Open in Use cases** to go to the use case itself.

Press **Esc** or **Close** to return to where you were.

![Use case details](screenshots/use-case-details.png)

### Complete, confirm and repeat

1. In step 5 click **Complete interview**. The app tells you how many use cases will be linked to the system
   (replacing the links of the previous interview), how many of them have no active rule and how
   many detection requests are created. The interview becomes read-only.
2. Click **Export PDF** and send the PDF to the business owner.
3. When the owner agrees, click **Record confirmation**. The interview goes from *Completed* to
   *Confirmed*.

Completing an interview has these effects:

- The system's **detection coverage** is the average weight of the linked use cases.
- The system page lists its **gaps**: risks no use case addresses, linked use cases without
  rules, and use cases whose rules get none (or only some) of their log sources.
- *Use cases* can be filtered by system, and *Priorities* raises the risk level of the linked rules.

![System detail](screenshots/system-detail.png)

When the review interval has passed, the system is due again. **Start re-interview** creates a
new draft as a copy of the last interview, so you only change what is different.

### Work on detection requests

Detection requests are the to-do list that interviews produce. **Build → Detection requests**
lists them for all systems; each system page lists its own.

Open a request to see its description. **Create rule** opens the new rule form with the request
title as the rule name; pick the L2 use case it belongs to. Set the request to *Implemented* once
the rule is in place.

1. Click **Change status** on a request.
2. Choose *Open*, *In progress*, *Implemented*, *Rejected* or *Not feasible*. Rejected and not
   feasible need a reason.
3. For *Implemented*, optionally enter the code of the use case or rule that implements it.

The status is shared by all interviews of the system, so a re-interview keeps it.

---

## 6. Purple team tests

Tests check whether rules really detect an attack. Each test covers one ATT&CK technique and is
linked to one or more rules and the **scopes** it covered. Find them under **Verification**.

### Plan a campaign

A **campaign** groups the tests of one scenario.

1. Open **Verify → Campaigns** and click **New campaign**.
2. Enter name, planned start and end, a description and the **red team accounts** that take part
   (an admin creates them on *Users*). Click **Save**.
3. Add tests:
   - **Add from use cases**: choose L2 use cases; the app proposes one test per ATT&CK technique of
     their rules, uses a library template for that technique if there is one, and asks which
     scopes each test covers.
   - **Add test**: enter title, technique, description, procedure, tools, expected detection,
     prerequisites and cleanup, or start from a library template. Link the rules and choose the
     covered scopes.
4. Choose the **collaboration** mode:
   - *Hidden*: the red team sees the blue team's results and comments only after the campaign is
     closed (blind test).
   - *Open*: the red team sees them at once.

   You can change the mode later on the **Team & collaboration** tab.
5. Click **Start campaign**. Results can only be entered while a campaign is running.

A campaign page shows the figures at the top (progress as the share of closed tests, with the
number of tests ready to close below it, *Detected* = blocked, *Alerted only*, *Missed* = not
detected with the number of *Logged* tests below it, and how many tests are in the red and in the
blue team's turn) and four tabs:

- **Tests**: the tests grouped by ATT&CK tactic, each marked *Closed* or *Ready to close* once red
  and blue are done. Filters: *Red's turn*, *Blue's turn*, *Ready to close*, *No rule* and *Gaps*.
  A click on a test opens a side panel with the current round, the red team's notes, earlier
  rounds and **Start round n**.
- **Result matrix**: one column per tactic, one tile per technique, coloured by the current
  result. Tests without a rule carry a warning.
- **Team & collaboration**: the red team accounts, the collaboration mode, **Edit** and **Delete**.
- **Activity**: the latest entries of all tests of the campaign.

**Copy as follow-up** creates a planned campaign with the same tests and rule links, no results
and the same red team accounts. It links back to the original.

![Purple team campaign](screenshots/purple-team-campaign.png)

### Run tests in rounds

Every test runs in one or more **rounds**. Each round has two halves:

1. **Red team**: **Record execution**: executed or not executable, start and end time, what was
   executed and notes (Markdown, with preview). The **Sources** and **Targets** (hosts, with an
   address) are free text and saved as you add them; they are not linked to assets.
2. **Blue team**: set the **Outcome**:

   | Result | Meaning | Effect |
   |---|---|---|
   | **Blocked** | The attack was prevented | Verifies the covered scopes |
   | **Alerted** | A rule fired | Verifies the covered scopes |
   | **Logged** | The events are in the SIEM, but nothing fired | Detection gap |
   | **Not detected** | Nothing was seen | Detection gap |

   On the test page the outcome control reads *Blocked · Alerted · Logged · None · N/A*: *None*
   is *Not detected*, and *N/A* is selected by itself when the red team marked the round not
   executable (no outcome is needed then). For *Blocked* and *Alerted*, add the detection time
   (the app shows the **time to detect**) and the detecting technologies. Add notes (Markdown,
   with preview). Under **Detection rules**, choose *hit*, *no hit* or *not set*
   for each linked rule from its dropdown. This is information only: the result you choose
   decides verification and gaps. Files can be attached to both halves.

The test page shows the latest round in three columns: **Run** (timeline, sources, targets,
expected detection and the earlier rounds, folded), **Red team** (description, technique and
phase, operator guidance with a **Copy** button, execution) and **Blue team** (outcome, notes, rule
hits, and the files under **Evidence**). The blue team sets the outcome right in the column and
saves it with **Save outcome** at the top. A bar above the columns shows the steps: red executes,
blue checks the logs, the result closes the round. The step that is up shows *your turn* to
whoever records it and *up next* to everyone else.

If the last result is a gap, fix the rule and click **Start round n** to test again. Comments
(Markdown, with preview) and all changes appear in the test's **History** and on the campaign's
**Activity** tab.

#### Close a test

Once red and blue are done (the latest round has an outcome, or the red team marked it not
executable), an admin or analyst clicks **Close test**. A closed test is locked: no new rounds,
no changes to the red or blue entries, the definition or the files, and no comments. The campaign
progress counts closed tests; finished tests that are not closed yet show as *Ready to close*.
**Reopen test** unlocks it again. Closing and reopening appear in the history and the audit log.
Tests of a closed campaign count as closed.

![Test with two rounds](screenshots/test-rounds.png)

A successful result verifies the covered scopes of each linked rule for the rule's verification
interval. A rule counts as **verified by tests** when every one of its scopes is covered; the
verification then appears on the rule page, marked *from test*. The rule page also shows its test
history and which scopes are covered.

Red team members can add their own tests while the campaign is running. They are marked
*created by the red team* until an analyst links the rules (filter **No rule**).

### Close the campaign

Click **Close campaign** when every test's latest round is finished. Tests that still wait for an
execution or a result are listed and block the close. With *Hidden* collaboration, the red team
now sees the blue team's results. **Reopen** brings a campaign back to running.

### Quick tests

For a single test without planning, use **Verify → Campaigns → Quick tests → New quick test**, or
**Quick test** on a rule page. Execution and result are recorded at once. A quick test without a
linked rule that fails becomes a gap of the technique itself (*No rule covers technique …*).
Quick tests can be closed like campaign tests; the list marks them *Closed* or, for admins and
analysts, *Ready to close*.

### Findings

**Verify → Findings** lists every rule (or technique) whose latest test was *Logged*
or *Not detected*. A gap closes when a later test succeeds. If you decide not to fix it, click
**Accept** and give a reason; the finding then no longer counts as open but stays in the history, and
a later test opens the question again.

![Findings](screenshots/detection-gaps.png)

### Test library

**Verify → Campaigns → Test library** holds reusable test scripts (title, technique, procedure, tools,
expected detection, prerequisites and cleanup). Create a template with **New template**, or
use **Save to library** on an existing test. A test made from a template is a copy, so changing
the template later does not change existing tests.

---

## 7. Output metrics

Output metrics show what rules produce in practice: per rule and month the **alerts**,
**incidents**, **false positives** and, optionally, **false negatives** (attacks missed and found
later). **Output metrics** shows monthly totals, the false positive rate and the rules with the
most false positives: tuning those first cuts the most noise.

![Output metrics](screenshots/output-metrics.png)

There are four ways to fill them:

1. **By hand**: in the *Output metrics* table of a rule page, click **Add** or **Edit** for a month.
2. **CSV import**: under *Settings → Import / Export* (or **Import incidents or figures** on
   *Output metrics*), upload a file with the columns `rule, period, alerts,
   incidents, false_positives, false_negatives, note` (period `YYYY-MM`, comma or semicolon
   separated). Click **Check** first: a file with any error imports nothing. Existing months are
   overwritten. **Export CSV** on *Output metrics* or under *Measure → Reports & exports* downloads
   the current numbers in the same format.
3. **Incident export from Microsoft Sentinel or Defender XDR**:
   1. Export the incident list (one row per incident) as CSV.
   2. Under *Settings → Import / Export*, in **Import incident export**, choose the file and click **Check and preview**.
   3. Review the preview: incidents in the file, matched to a use case, new or changed months
      (before → after) and ignored incidents.
   4. Click **Apply to … months**.

   An incident is matched to a rule by its name: the whole name is the rule's code, one of its
   SIEM rule IDs or its SIEM name; or a part of the name such as `ACME:IA-LNX-01:Password Spray`
   is the code or a SIEM rule ID; or the name starts with the rule's SIEM name. Unmatched
   incidents are listed; add the ID from their name as a **SIEM rule ID** on the right rule to
   count them next time. Per month of *Created on*, alerts are the matched incidents, incidents
   the true positives and false positives the false positives. Importing the same incidents again
   recounts instead of adding twice.
4. **SIEM push**: the SIEM sends counts through the API (see the README, *SIEM integration*).

---

## 8. ATT&CK coverage

**ATT&CK coverage** shows the MITRE ATT&CK Enterprise matrix (bundled with the app, so it works
offline). Each technique is coloured by the best weight of an operational rule mapped to it; a rule
on a sub-technique also counts for its parent. Click a technique to see its rules.

![ATT&CK coverage](screenshots/attack-coverage.png)

- The summary shows how many techniques have a rule, how many have a scored rule, how many rules
  are mapped and which tactics have no coverage.
- **Download Navigator layer** exports the view for the ATT&CK Navigator (score = weight × 100).
- The MaGMa catalogue uses 2017 technique IDs, many of which were later revoked. The page lists
  outdated IDs; an admin replaces revoked IDs by their successor with **Review update**. Deprecated
  IDs without a successor must be mapped by hand on the rule.

Admins choose where the ATT&CK data comes from under **Settings → MITRE ATT&CK data**: **Offline**
uses the bundled data, which an admin updates by importing MITRE's `enterprise-attack.json`;
**Online** checks MITRE's GitHub repository once a day. Newer data replaces the bundled data; the
version in use is shown on the suggestions page.

---

## 9. History, trends and reports

**History & trends** shows how the SOC develops over time.

![History and trends](screenshots/history-trends.png)

- **Snapshots** freeze all scores, statuses and counts. One is taken automatically every month
  (configurable by the administrator); click **Take snapshot** to add one with a label, for example
  *Before Q4 purple team*.
- **Control metrics** show the trend of each key figure since the first snapshot, as charts or as
  a table.
- **Compare** two snapshots (or a snapshot with now) to see which rules changed, were added or
  removed.
- The **Change log** lists all status changes, filterable by change driver.

**Measure → Reports & exports** collects every download: the PDF management report, the Excel
and JSON exports, the ATT&CK Navigator layer, the output metrics CSV and a pointer to the interview
reports of each system. Imports are under *Settings → Import / Export*.

**Download PDF report** (also on Home) creates a management report: key figures, the SOC score
trend, detection per L1, top priorities, driver coverage, ATT&CK coverage per tactic, the
noisiest rules and overdue verifications.

---

## 10. Import, export and git

**Settings → Import / Export** exchanges the catalogue with the classic **MaGMa UCF Tool** Excel
workbook. Downloads are under **Measure → Reports & exports**:

- **Download Excel (.xlsx)** writes the classic layout (L1 UC, L2 UC, L3 UC, Drivers, References)
  with its formulas, plus extra columns for fields only the app has.
- **Import from Excel** reads the same layout, also from the original tool:
  1. Choose the workbook and the mode: **Merge** adds and updates by ID; **Replace** (admin only)
     also removes everything that is not in the file.
  2. Click **Preview** to see what would be new, changed, unchanged or removed, with notes per row.
     Nothing is saved yet.
  3. Click **Import**.

  The import follows the same rules as the app: the definition of done is checked before a use
  case becomes *Operational*, and every status change goes to the change log.
- **Download JSON export** contains everything, including verifications, the change log, output
  metrics and the configuration history. It is meant for reporting and other tools and cannot be
  imported again; backups are made from the database (see the README).

**Git repository.** When the administrator has connected a git repository, this page shows its
state. Every configuration commit is pushed as a real git commit to
`usecases/<L1>/<L2>/<L3>.json`, and tags become `<code>/<tag>`. With two-way sync, changes that
people push to those files are read back into the app as new commits (*from git*). Changes that
could not be taken over (conflict, invalid JSON, unknown path) are listed here. Admins can
**Sync now**.

---

## 11. Settings

All setup and administration pages are sections of **Settings** at the bottom of the sidebar.
Users, Single sign-on and the app settings are for admins, the audit log also for auditors;
Business drivers, STRIDE mapping, Reference lists, Import / Export and Integrations are open to
analysts too (auditors read only).

| Page | What you do there |
|---|---|
| **Users** | Add local users with a role (**Add local user**), change roles, disable or delete accounts, reset passwords and two-factor login. Red team accounts have an end date: fixed, or following the end of their campaigns. SSO accounts get their role from the identity provider |
| **Audit log** | Every sign-in and change with old and new values, imports, settings changes and the client address |
| **Single sign-on** | Sign-in through Microsoft Entra ID or another OpenID Connect provider: the values your IAM team needs (with a text to copy into a ticket), tenant or issuer, client ID and secret, **Check connection**, which IdP roles or groups give which app role, and **Test sign-in** |
| **SIEM name of rules, MITRE ATT&CK data, Verification intervals, Evidence storage** | The **SIEM name** format of rules, such as `$companyName:$ucID:$ucName`, with your own variables (`companyName = MYCORP`). Built-in variables: `$ucID`, `$ucName`, `$l2ID`, `$l1ID`. The ATT&CK data in use (offline or online). The default **interval for log source checks**. The space used by interview evidence |
| **STRIDE mapping** | Which L2 use cases each STRIDE category proposes in interviews, the **proposal threshold** (1–25) and the **log source filter**. Lists L2 use cases no category proposes. **Restore default mapping** resets it |
| **Reference lists** | Threat actors, detection technologies and scopes (analysts too); log sources are under *Build → Log sources* |
| **Business drivers** | Business drivers, compliance sources and requirements (analysts too) |
| **Integrations** | **API tokens** for the SIEM (*SIEM push only*, *Read only* or both), the SIEM rule inventory, SIEM rules without a use case (with suggestions by ATT&CK technique) and rules disabled in the SIEM but operational in the app |
| **Import / Export** | Excel import (replace: admin only), DeTT&CT import, incident export and output metrics CSV, git sync and, where enabled, loading demo data |

**Single sign-on.** Set it up under *Settings → Single sign-on* in four steps:

1. **Information for your IAM team.** The redirect URI, flow, scopes and roles the identity provider
   needs. **Copy as text for a ticket** puts it all into one text.
2. **Connection.** For *Microsoft Entra ID* enter the directory (tenant) ID, the application (client)
   ID and the client secret; for another OpenID Connect provider the issuer URL instead.
   **Check connection** shows whether the provider is reachable and the client ID and secret work.
3. **Roles.** Map the IdP's app roles or groups to admin, analyst or auditor, and choose whether
   people without a match get no access or a default role. Red team accounts are always local.
4. **Test and turn on.** **Test sign-in** signs you in at the IdP and shows what it sent and which role
   that gives, without creating an account. Then turn on the sign-in button and save.

After that the sign-in page shows *Sign in with Microsoft* (or your own label). Users are created
on their first sign-in, and their role follows the IdP at every sign-in. The client secret is
stored encrypted and never shown again. When SSO is set in the server's environment (`OIDC_*`),
the page only shows those values. The Entra ID steps for your IAM team are in the README.

---

## 12. Your account and language

Click your name at the bottom of the sidebar to open **Account**.

- **Change password** (local accounts). Changing it signs you out everywhere else.
- **Two-factor login** (local accounts):
  1. Click **Set up** and confirm with your password.
  2. Scan the QR code with an authenticator app (or type the key) and enter the 6-digit code.
  3. Save the eight **recovery codes**. Each signs you in once if you lose your phone; they are not
     shown again. **New recovery codes** replaces them.

  From now on the sign-in page asks for the code after the password. If you lose both phone and
  recovery codes, an admin can reset the second factor on *Users*.
- SSO accounts manage password and second factor at the identity provider.

**Language.** Choose English, German (Deutsch) or Dutch (Nederlands) at the bottom of the sidebar
or on the sign-in page. The choice is saved on your account and follows you to other browsers.
Without a choice the browser language is used. The data itself (use case names, descriptions, the
ATT&CK catalogue) stays as entered.

---

## 13. Common questions

**Why does my rule not count towards the SOC score?**
Only rules in *Operational* or *Maintenance* with effectiveness, implementation and coverage set
are scored, and only under an applicable L1. The rule page says what is missing.

**Why can I not set a use case to Operational?**
The definition of done is not complete. Tick the missing items on the rule or L2 page, or ask an
admin to skip the check.

**Why is a rule overdue although we tested it in a campaign?**
A test verifies a rule only when every scope of the rule is covered by a successful result
(*Blocked* or *Alerted*) within the verification interval. The *Tests* box on the rule page shows
which scopes are still open.

**Why were incidents ignored by the incident import?**
Their name does not contain the rule's code, a SIEM rule ID or the SIEM name. Add the ID used in
the incident name as a **SIEM rule ID** on the rule and import the file again.

**Can I undo a configuration change?**
Yes. In *Configuration → History* click **Restore** on the old version. This adds a new commit
with the old content.

**Where is the history of a status change?**
In the *Change log* of the use case and, for all use cases, on *History & trends*. Every other
change is in the audit log.
