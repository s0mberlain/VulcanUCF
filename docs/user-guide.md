# Vulcan UCF user guide

This guide explains how to work with Vulcan UCF day to day. It is written for SOC analysts,
detection engineers, purple team members and the people who report on the SOC.

- New to the app? Read [Getting started](#1-getting-started) and skim the [concepts](#2-concepts).
- Looking for one task? Use the [I want to …](#i-want-to-) table.
- Each chapter after that follows one group of the menu: **Plan**, **Build**, **Verify**,
  **Measure** and **Settings**.

Installation, configuration, operations and the API are in the [README](../README.md). All
screenshots use generated demo data with made-up names.

## Contents

1. [Getting started](#1-getting-started)
   - [The menu](#the-menu)
   - [Home](#home)
   - [My work](#my-work)
   - [I want to …](#i-want-to-)
   - [Your account and language](#your-account-and-language)
   - [Help and explanations](#help-and-explanations)
2. [Concepts](#2-concepts)
   - [Use cases on three levels: L1, L2 and L3](#use-cases-on-three-levels-l1-l2-and-l3)
   - [Metrics and scores](#metrics-and-scores)
   - [Lifecycle and definition of done](#lifecycle-and-definition-of-done)
   - [Checks and tests](#checks-and-tests)
   - [Business and compliance drivers](#business-and-compliance-drivers)
   - [Roles](#roles)
   - [Glossary](#glossary)
3. [Plan](#3-plan)
   - [Threat modelling with business owners](#threat-modelling-with-business-owners)
   - [Priorities](#priorities)
   - [Exceptions](#exceptions)
   - [ATT&CK coverage](#attck-coverage)
4. [Build](#4-build)
   - [Use cases and rules](#use-cases-and-rules)
   - [Detection requests](#detection-requests)
   - [Log sources](#log-sources)
5. [Verify](#5-verify)
   - [Due checks](#due-checks)
   - [Campaigns](#campaigns)
   - [Quick tests and the test library](#quick-tests-and-the-test-library)
   - [Findings](#findings)
6. [Measure](#6-measure)
   - [Output metrics](#output-metrics)
   - [History & trends](#history--trends)
   - [Reports & exports](#reports--exports)
7. [Settings](#7-settings)
   - [What is where](#what-is-where)
   - [Risk owners](#risk-owners)
   - [Import / Export](#import--export)
   - [Single sign-on](#single-sign-on)
8. [Common questions](#8-common-questions)

---

## 1. Getting started

### The menu

The menu follows the life of a use case: **plan** what to detect, **build** it, **verify** that it
works and **measure** the result.

| Group | Pages | Use it to |
|---|---|---|
| *(top)* | **Home**, **My work** | See what needs attention and what is on your list |
| **Plan** | **Threat modelling**, **Priorities**, **Exceptions**, **ATT&CK coverage** | Decide what the SOC should detect next |
| **Build** | **Use cases**, **Detection requests**, **Log sources** | Maintain the catalogue, rules and log sources |
| **Verify** | **Due checks**, **Campaigns**, **Findings** | Prove that rules and log sources still work |
| **Measure** | **Output metrics**, **History & trends**, **Reports & exports** | Report on the SOC and download data |
| *(bottom)* | **Settings**, **Help** | Set up the app (each role sees only the sections it may open); read this guide |

A number next to an entry counts what needs work there, for example overdue checks or open
detection requests. When the window is lower than the menu, the menu scrolls and keeps the current
page in view. Links from before December 2026 (such as `/drivers` or `/admin/users`) still work
and lead to the new place.

### Home

**Home** is the start page. It answers "how are we doing, and what needs attention?":

- **Needs attention**: one line per kind of open work, each with a link. For example rules whose
  last check found issues, rules that are *late* (past their check date or never verified, one
  number with both parts), open detection requests, uncovered threats in systems, interviews that
  are due, open findings from tests, log sources with failed checks, exceptions that end within
  30 days or are open again, and overdue tasks. A gap with an [exception](#exceptions) in force is
  not counted.
- **Key figures**: the SOC detection score and the other figures explained in
  [Metrics and scores](#metrics-and-scores). Click a figure to open the page behind it.
- Detection per L1 use case, recent configuration commits and the coverage per business driver and
  compliance source.

**Open my work** goes to [My work](#my-work), where the day's work starts. **Download PDF report**
creates the management report (see [Reports & exports](#reports--exports)).

When part of Home cannot be loaded, it says so with **Try again**; a figure that did not load shows
**–** instead of a value, and *Needs attention* says that it may be incomplete rather than
"nothing needs attention".

![Home](screenshots/home.png)

### My work

**My work** lists everything that is open in one place, most urgent first:

- rule and log source checks that failed, are overdue or are due within 30 days;
- open tasks;
- open detection requests;
- open findings from tests;
- [exceptions](#exceptions) that need something: a proof, a change, an approval, or a decision
  because they end soon, expired or were reopened.

Switch between **For me** and **Team**. *For me* shows the tasks assigned to you, the rules and log
sources you checked last and the log sources you own. *Team* shows everything. Detection requests
and findings have no responsible person yet, so they are only listed under *Team*. An exception is
under *For me* when you asked for it, or when it waits for an approval you may give.

Filter by type with the chips, or search. Each row has one button that leads to the page where the
work is done. The number next to *My work* in the menu counts the items under *For me*.

If one of the lists cannot be loaded, the page names it and offers **Try again**. Its chip and the
menu number show **–** (hover for the reason) instead of a count, so a failed load never looks like
"nothing to do".
**All tasks** opens the full [task list](#track-work-with-tasks).

![My work](screenshots/my-work.png)

### I want to …

| I want to … | Go to |
|---|---|
| see what needs my attention | [Home](#home) or [My work](#my-work) |
| add a new detection rule | Build → Use cases → **New** ([how](#create-a-use-case-or-rule)) |
| record that a rule still works | Rule page → **Record check** ([how](#check-a-rule)) |
| check a log source | Verify → Due checks → *Log sources* ([how](#check-a-log-source)) |
| set a rule to *Operational* | Rule page → **Change status** ([how](#change-the-status)) |
| find out what to improve next | Plan → Priorities ([how](#priorities)) |
| accept a gap for a limited time | **Accept risk** next to the gap, or Plan → Exceptions ([how](#ask-for-an-exception)) |
| approve an exception | My work → *Exceptions* ([how](#approve-or-send-back)) |
| understand a score or rating | the **ⓘ** next to it, or **Help** ([how](#help-and-explanations)) |
| interview a business owner about a system | Plan → Threat modelling ([how](#threat-modelling-with-business-owners)) |
| see which ATT&CK techniques we cover | Plan → ATT&CK coverage ([how](#attck-coverage)) |
| plan a purple team exercise | Verify → Campaigns → **New campaign** ([how](#plan-a-campaign)) |
| test one rule quickly | Rule page → *Tests* → **Quick test** ([how](#quick-tests)) |
| fix or correct a test that already ran | Test page → **Edit test**, **Back to red** or **Back to blue** ([how](#edit-a-test-and-hand-a-round-back)) |
| remove a test from a campaign | Test → **Delete test** ([how](#delete-a-test)) |
| label and filter tests and campaigns | **Tags** in the dialogs and the tag filter ([how](#tags)) |
| see an L1 use case with its L2 use cases | Build → Use cases → click the L1 name ([how](#l1-use-case-details)) |
| open a rule by its ID | **Go to rule** in the menu, or Ctrl K (⌘K on a Mac) on any page |
| see which attacks were missed | Verify → Findings ([how](#findings)) |
| import alert and incident numbers | Measure → Output metrics → **Import incidents or figures** ([how](#fill-the-output-metrics)) |
| download a report or export | Measure → Reports & exports ([how](#reports--exports)) |
| import the classic MaGMa Excel workbook | Settings → Import / Export ([how](#excel-workbook)) |
| change several use cases at once | Build → Use cases → **Select** ([how](#edit-several-use-cases-at-once)) |
| turn on two-factor login | Your name at the bottom of the menu ([how](#your-account-and-language)) |

### Your account and language

Click your name at the bottom of the menu to open **Account**.

- **Change password** (local accounts). This signs you out on every other device.
- **Two-factor login** (local accounts):
  1. Click **Set up** and confirm with your password.
  2. Scan the QR code with an authenticator app, or type the key, and enter the 6-digit code.
  3. Save the eight **recovery codes**. Each one signs you in once if you lose your phone. They are
     not shown again; **New recovery codes** replaces them.

  From then on the sign-in page asks for a code after the password. If you lose both your phone
  and the recovery codes, an admin can reset your second factor under *Settings → Users*.
- Accounts that sign in with single sign-on manage their password and second factor at the
  identity provider.

**Language.** Choose English, German (Deutsch) or Dutch (Nederlands) at the bottom of the menu or
on the sign-in page. The choice is saved on your account and follows you to other browsers.
Without a choice, the browser language is used. Your data (use case names, descriptions, the
ATT&CK catalogue) stays as it was entered.

### Help and explanations

Help is at hand without getting in the way:

- **ⓘ next to a score, rating or term** (weight, potential, the key figures on Home, risk score,
  priority and more): hover over it, tab to it or tap it for a short explanation with its formula.
  **Learn more in the guide** opens the matching section in the help panel. Escape, a click
  elsewhere or moving on with Tab closes it.
- **?** next to a page title opens the section of this guide about that page in a **help panel**
  on the right, so the page stays in view. Pressing the **?** key does the same anywhere outside a
  text field. Links in the panel open other sections there (**Back** returns), **Open full guide**
  shows the whole guide, and Escape or the × closes the panel.
- **Help** at the bottom of the menu shows the whole guide inside the app, for every role. It
  matches the version you run and works without internet access. The contents list on the left has
  a search over the guide and the terms; **Scores and ratings at a glance** collects all the short
  explanations in one place (click it to unfold).

The short explanations, the contents and the headings are translated; the text of the guide is in
English. If your organisation keeps
its own documentation, an admin can link it on the Help page with `HELP_URL` (see the
[README](../README.md#configuration)).

![A score explained on Home](screenshots/help.png)

![The help panel beside Due checks](screenshots/help-panel.png)

---

## 2. Concepts

### Use cases on three levels: L1, L2 and L3

Vulcan UCF implements the FI-ISAC **MaGMa Use Case Framework**. A use case describes something the
SOC wants to detect, on three levels:

| Level | What it is | Example code | Example |
|---|---|---|---|
| **L1** | A broad category, mostly an attack phase or business threat | `AO` | Action on Objectives |
| **L2** | A threat scenario within that category | `AO-ACC` | Account breached |
| **L3** | A detection rule that implements the scenario in the SIEM | `AO-ACC-01` | Detect Unauthorized Usage of Valid Accounts |

The code of a child starts with the code of its parent: `AO-ACC-01` belongs to `AO-ACC`, which
belongs to `AO`. L1 and L2 describe the *why* (purpose, threat actors, risk, drivers). L3 rules
describe the *how* (metrics, log sources, ATT&CK techniques, SIEM configuration). In this guide,
"use case" means an L1 or L2 and "rule" means an L3.

On first start the app holds the default MaGMa catalogue, which you can extend with your own use
cases and rules. An L1 can be marked **not applicable** to your organisation. It is then left out
of every score, together with all its L2 use cases and rules.

### Metrics and scores

Each rule is rated with three values between 0 and 100 %:

| Metric | Question it answers |
|---|---|
| **Effectiveness** | How well does the rule detect the threat if it runs everywhere? |
| **Implementation** | How far is the rule built, tuned and running? |
| **Coverage** | Which share of the systems in scope send the logs the rule needs? |

From these the app works out:

- **Weight** = effectiveness × implementation × coverage: how much detection the rule really
  delivers today.
- **Potential** = effectiveness − weight: how much it could still gain.

Only rules in status *Operational* or *Maintenance* with all three metrics set get a score. Home
combines them into these key figures:

| Figure | Meaning |
|---|---|
| **SOC detection score** | Average weight per L1, averaged over the applicable L1 use cases. Every L2 counts equally in its L1. L2 use cases without scored rules are left out and shown as gaps |
| **Catalogue coverage** | The same average, but an L2 without scored rules counts as 0. One perfect rule in one of ten L2 use cases gives a 100 % SOC score but 10 % catalogue coverage |
| **Framework completeness** | Share of L2 use cases that have scored rules |
| **Verification health** | Share of operational rules whose check is up to date |
| **Assessment coverage** | Share of active rules that have all three metrics |
| **Growth potential** | Average effectiveness − weight (lower is better) |

A figure is rated *Good* from 70 %, *Fair* from 40 % and *Poor* below. For figures where lower is
better, the scale is mirrored.

### Lifecycle and definition of done

Every L2 use case and every rule has a lifecycle status:

| Status | Meaning |
|---|---|
| **Onboarding** | Being built. New rules start here |
| **Operational** | Live and expected to work |
| **Maintenance** | Live, but being tuned or reworked |
| **Offloading** | Being phased out |
| **Retired** | No longer in use |

Any status can follow any other, with two exceptions:

- A use case only becomes *Operational* when its **definition of done** is complete: log sources
  deliver data, the scope is implemented, incident response and roles are documented, and the
  rules are implemented, tested and documented. An admin can skip this check; that is recorded.
- A *Retired* use case goes back to *Onboarding* first. That empties the checklist, so the way back
  to *Operational* needs a fresh checklist.

Every status change goes into the **change log** with a change driver and a note (see
[Change the status](#change-the-status)).

### Checks and tests

Rules and log sources must be checked again at regular intervals:

- A **rule** in *Operational* or *Maintenance* is due every 180 days by default, or after the
  interval set on the rule. A rule that was never checked, or whose last check is older than its
  interval, is **overdue**.
- A **log source** is checked for log intake, configuration, filtering and responsibilities, by
  default every 180 days.

A check that found issues does not count until a later check is OK.

You record a check by hand with **Record check**. A successful **purple team test** also counts as
a check of the rules it covers (see [Campaigns](#campaigns)).

### Business and compliance drivers

Drivers explain *why* the SOC monitors a threat:

- **Business drivers**, such as protecting online payments.
- **Compliance drivers**: requirements grouped by a compliance source, for example DORA, NIS2 or an
  internal policy.

Drivers are linked to L2 use cases. The rules and the L1 of that L2 inherit them (read-only).
**Driver coverage** is the average weight of the linked L2 use cases, where an L2 without scored
rules counts as 0. A driver without any linked use case is a *gap*. One below 30 % has *low
coverage* (an administrator can change this threshold with `DRIVER_LOW_COVERAGE`). Each linked
driver raises the [priority](#priorities) of the L2's rules by 10 %, at most 50 %.

### Roles

| Role | Can |
|---|---|
| **Admin** | Everything, including users, settings, the STRIDE mapping and deletes |
| **Analyst** | Read and change use cases, rules, drivers, reference lists, log sources, systems, interviews and tests (as blue team) |
| **Auditor** | Read everything, including the audit log; change nothing |
| **Red team** | Only the campaigns they are assigned to. They record how tests were executed. These are local accounts with an end date |

Buttons you may not use are hidden or disabled, and read-only pages say so.

### Glossary

Some words sound alike but mean different things:

| Term | Meaning |
|---|---|
| **Check** | Recording that a rule or log source still works (*Record check*). Due again after its interval |
| **Test** | A purple team test: the red team runs an attack, the blue team records whether it was detected. A successful test also counts as a check |
| **Due checks** | Rules and log sources whose check failed, is overdue or is due soon (*Verify → Due checks*) |
| **Findings** | Tests where the attack was only logged or not detected (*Verify → Findings*) |
| **Coverage gaps** | High-risk ATT&CK techniques without a rule (*Plan → ATT&CK coverage*) |
| **Driver gaps** | Business or compliance drivers without a linked use case (*Plan → Priorities*) |
| **Uncovered threats** | Threats of a system from an interview that no use case addresses (*Plan → Threat modelling*) |
| **Exception** | A gap that is accepted until a date, with a risk owner and the approval of a second person (*Plan → Exceptions*) |
| **Risk owner** | The person who carries the risk of an exception. A contact, not a user account (*Settings → Risk owners*) |
| **Detection request** | A request to the use case team for a new detection, usually from an interview (*Build → Detection requests*) |
| **Scope** | Where a rule applies, for example *All users* or *Wireless networks*. Tests must cover every scope of a rule to count as its check |

---

## 3. Plan

### Threat modelling with business owners

Threat modelling links the use case catalogue to the business. For each important application or
platform (a **system**) an analyst interviews the business owner, rates the threats with STRIDE
and checks whether the SOC can detect them. What is missing becomes a
[detection request](#detection-requests).

#### Add a system

1. Open **Threat modelling** and click **New system**.
2. Enter the name, the business owner (a contact, not a user account), department, e-mail,
   criticality (1–5), data classification, whether it is internet-facing and the **review
   interval** in months (12 by default).
3. Click **Save**.

The list shows each system's detection coverage, gaps, last interview and interview status.
**Interview due or missing** shows the systems that need an interview. A system you no longer need
can be archived: it is hidden, no longer due and has no effect on priorities.

#### Run the interview

On the system page click **Start interview**. The interview is a wizard with five steps:

- The **step list** on the left shows where you are and what is done. Click a step to go there.
- **Save and continue** saves and opens the next step. **Save draft** keeps your work so you can
  continue later.
- The **live summary** on the right shows your progress, a small threat matrix, the threats that
  apply (highest risk first), the use cases by state and the detection requests. Under **Needs
  attention** it lists what is still open, such as a threat without a rating or a component
  without log sources. Click an entry to go there.

**Step 1 · Interview.** The date, participants and notes (Markdown). Attach **evidence** such as
architecture diagrams, PDFs, images, Threat Modeling Tool files or PowerPoint files (.pptx, up to
20 MB each) by drag and drop or with **Add files**.

**Step 2 · Components.** Split the system into a few **components**, for example web front end,
API, database and admin access. For each one, choose the **log sources** it sends to the SIEM;
proposed use cases are checked against them. Each card shows how many of its six questions are
answered and warns when a component has no log sources.

![Interview: components](screenshots/interview-components.png)

**Step 3 · Threats.** You go through one component at a time; the step list shows the answered
questions of each (for example 5/6). For each STRIDE category the app asks a plain question you can
read out to the business owner, for example *"Could someone pretend to be a legitimate user or
system on the web front end?"*. Answer **Yes, it applies**, **No** or **Not discussed**.

For each threat that applies:

1. Describe **what could happen**, in the owner's words.
2. Click a square in the **risk grid**. Rows are the likelihood (1 rare to 5 almost certain),
   columns the impact (1 minor to 5 severe). The square shows the risk score (likelihood × impact,
   1–25); the text below says whether it reaches the proposal threshold. The arrow keys move
   through the grid.
3. Optionally add **further threats** linked to MITRE ATT&CK techniques, for example password
   spraying (T1110.003). They use the same risk grid.

**Next: …** opens the next component; after the last one, **Next: use cases** opens step 4.
**Mark n undecided as "does not apply"** answers the rest of a component in one click.

![Interview: threats of one component](screenshots/threat-modelling.png)

**Step 4 · Use cases.** The app proposes use cases for every threat:

- A STRIDE threat with a risk score at or above the **proposal threshold** (8 by default) proposes
  the L2 use cases mapped to its category in the STRIDE mapping (*Settings → STRIDE mapping*).
- A custom ATT&CK threat proposes the L2 use cases whose rules cover one of its techniques.
- With the log source filter on, a use case whose active rules need log sources the component does
  not deliver is **held back** and listed separately.

Add use cases (a whole L2 or a single rule) with **Add use case**, and remove proposals with a
reason. The **risk / coverage matrix** shows each component × threat as *Covered*, *Partly
covered*, *Gap* or *Below threshold*. Click a cell to jump to the threat. Switch between **By
risk** and **By use case**. A cell with ↗ and a number has that many detection requests.

To ask the use case team for a new detection, add a **detection request**. You can add one to any
threat that applies, also when use cases already cover it. A threat can have several requests,
and one request can cover several threats, also of different components (for example credential
stuffing against both the web front end and the API):

1. Click **Add detection request** on the threat, or under *Detection requests*. On a threat, that
   threat is already ticked. From a use case that nothing detects (**Create detection request**
   next to it), all threats of that use case are ticked.
2. Enter what the SOC should detect, tick the threats it covers (at least one) and, optionally,
   explain why.
3. Click **Save**. Requests can be edited or removed until the interview is completed.

A request shows under each of its threats but counts once. When a threat no longer applies, or
its component is removed, a request that covers other threats only loses that one; a request left
without threats is removed. The confirmation tells you how many requests are affected each way. A
request that is no longer *Open* cannot lose its last threat: set it back to *Open* or remove it
first.

The description is **Markdown**. Put queries, log samples or indicators between two lines of three
backticks to show them as a **code block**, and add the language after the first backticks (for
example `` ```kql `` or `` ```spl ``) to label it. *Preview* shows the result while you write.
Code blocks get a **Copy** button wherever the request is shown and are printed unchanged in the
interview PDF.

**Step 5 · Overview and complete.** Check the result before you complete the interview. Three tabs
show it from different sides:

- **Matrix**: all risks per component and STRIDE category, and a risk map of the rated threats.
- **Use case board**: every accepted use case with the threats it should detect, in columns by
  what the use case team has to do next: *Detects today*, *Log sources missing* and *No active
  rule*. The last column lists the **detection requests** per threat and any gap without a request.
- **Threat list**: every threat in one table with its score, coverage, use cases and requests.

![Overview: use case board](screenshots/use-case-board.png)

#### Use case details

Click a use case on the board, in the threat list, or **Details** in step 4. A side panel shows:

- what the use case detects and its state for this system, with a sentence that explains it;
- the threats of this interview it covers, with their risk scores;
- its rules with status, whether they count for detection, when they were last checked and their
  log sources, each marked ✓ when the threatened components deliver it and ✗ when not;
- its ATT&CK techniques and the other systems it is linked to;
- **Open in Use cases** to go to the use case itself.

Press **Esc** or **Close** to return.

![Use case details](screenshots/use-case-details.png)

#### Complete, confirm and repeat

1. In step 5 click **Complete interview**. The app says how many use cases will be linked to the
   system (replacing the links of the previous interview), how many of them have no active rule
   and how many detection requests are created. The interview becomes read-only.
2. Click **Export PDF** and send the PDF to the business owner.
3. When the owner agrees, click **Record confirmation**. The interview goes from *Completed* to
   *Confirmed*.

A completed interview shows a **Next steps** box with what is still open, for example linked use
cases without an active rule and open detection requests.

Completing an interview has these effects:

- The system's **detection coverage** is the average weight of the linked use cases.
- The system page lists its **gaps**: risks no use case addresses, linked use cases without rules,
  and use cases whose rules get none (or only some) of their log sources.
- *Use cases* can be filtered by system, and *Priorities* raises the risk level of the linked
  rules.

![System detail](screenshots/system-detail.png)

When the review interval has passed, the system is due again. **Start re-interview** creates a new
draft as a copy of the last interview, so you only change what is different.

### Priorities

*Priorities* answers the question "what should we improve next?".

![Priorities](screenshots/priorities.png)

1. Give each L2 use case a **risk level** from 1 to 5 (**Edit use case** on the L2). A rule follows
   its L2 unless you set its own risk level on the rule page.
2. Optionally set a **target implementation**. Without one, the risk level sets the target: by
   default 40 % for risk 1, then 50 %, 60 %, 75 % and 90 % for risk 5.
3. Open **Priorities**. Active rules are sorted by

   **priority = gap to target × risk level ÷ 5 × driver boost**

   - The *gap to target* is target − implementation. A rule that meets its target has priority 0.
   - A rule without an implementation score counts its whole target as gap, so unassessed
     high-risk rules show up at the top instead of disappearing.
   - Each driver linked to the rule's L2 raises the priority by 10 %, up to 50 %.
   - A completed threat modelling interview can raise the risk level of the rules that cover a
     system's risks (shown as *Risk … from system …*). The higher of the two risk levels counts.

The figures at the top show how many rules are below target, the average gap, rules without a risk
level and the driver gaps. **Driver coverage** lists each business and compliance driver with its
coverage. Filter by L1, minimum risk level or *only below target*.

### Exceptions

Some detection gaps cannot be closed right away. An **exception** accepts such a gap *until a
date*, with a reason, a risk owner and the approval of a second person. **Plan → Exceptions** is
the register of all of them, which is also what an auditor asks for.

![Exceptions](screenshots/exceptions.png)

| Kind of gap | It is a gap when | Where to ask |
|---|---|---|
| Finding from a test | the latest test was *Logged* or *Not detected* | Findings, test page, rule page |
| Rule below target | the implementation is rated below its target | Rule page, Priorities |
| Technique not applicable | a suggested technique does not occur in your environment | ATT&CK coverage → Suggestions, Coverage gaps |
| Threat without use case | no use case covers a threat of the last interview | System page |
| Log source not checked | it was never checked, or the last check found issues | Due checks → Log sources, Log sources |
| Compliance requirement | it has no use case or low coverage | Priorities → Driver coverage, Settings → Business drivers |

**An exception never changes a score.** Effectiveness, implementation, coverage, priority and all
figures stay the same. The gap only carries the label *Accepted until …* and is no longer counted
as open work in *My work*, on *Home* and in the open findings and suggestions.

#### Ask for an exception

1. Click **Accept risk** next to the gap, or **New exception** in the register and pick the gap.
2. Fill in the reason, what limits the risk meanwhile (*compensating controls*), how and until when
   the gap will be fixed, the residual risk (1 to 5), the risk owner and the duration: 3, 6 or 12
   months.
3. **Send request**.
4. Attach the **proof** that the risk owner agrees: a signed form, minutes, or their email saved as
   PDF (PDF, PNG or JPEG).

For **Not applicable** a reason and the time of the next check (6 or 12 months) are enough.

#### Approve or send back

A request with its proof shows up under *My work* of every other admin. Nobody can approve their
own request; with only one admin it waits for a second one. Open the proof, tick that it comes from
the risk owner and fits the request, and click **Approve**. If something is missing, **Send back**
with a note; the requester changes the request and sends it again. The exception starts on the day
of the approval and ends on the date in the request.

#### What happens afterwards

- **Ends soon**: 30 days before the end it appears in *My work* and on *Home*. **Renew** (from 60 days before the end) sends a new
  request; the approved version stays in force until the new one is approved or the date has
  passed. After more than 12 months in a row the exception says how long the gap has been accepted.
- **Expired**: the day after the end date the gap counts as open again.
- **Reopened**: a later test misses the attack again, the risk of the rule rises, or a new interview
  rates the threat higher. The exception names the reason and the gap counts as open until a new
  version is approved.
- **Close as fixed**: when the gap no longer exists the page suggests it. An exception is never
  closed by itself.
- **Revoke**: an admin ends the approval at once.

An approved exception cannot be deleted. It keeps every version with its proof, and a copy of the
gap even when the test, rule or system behind it is deleted. To hand the register to an auditor,
choose a period under [Reports & exports](#reports--exports).

#### Entries from before the register

Findings that were *accepted* and techniques marked *not applicable* before the register existed
are listed as **Needs review**. They still count as accepted for 90 days after the update.
**Complete** a finding with a risk owner and proof; for a technique another admin only confirms it.

### ATT&CK coverage

**ATT&CK coverage** has three tabs. The MITRE ATT&CK Enterprise data is bundled with the app, so
it works offline.

#### Matrix

The ATT&CK matrix, each technique coloured by the best weight of an operational rule mapped to it.
A rule on a sub-technique also counts for its parent. Click a technique to see its rules.

- The figures show how many techniques have a rule, how many have a scored rule, how many rules
  are mapped and which tactics have no coverage.
- **Download Navigator layer** exports the view for the
  [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (score = weight × 100).
- The MaGMa catalogue uses technique IDs from 2017, many of which were later revoked. The page lists
  outdated IDs, and an admin replaces revoked IDs by their successor with **Review update**.
  Deprecated IDs without a successor must be mapped by hand on the rule.

![ATT&CK coverage](screenshots/attack-coverage.png)

#### Suggestions

**Suggestions** lists the ATT&CK techniques your log sources can already see, so you know which
rules are worth building. It needs the [data components](#data-components) of your log sources.
Techniques are ranked by

**score = data coverage × risk level ÷ 5 × (1 + driver boost) × 100**

- *Data coverage* is the share of the data components the technique needs (for the chosen
  platforms) that a log source delivers. *Partial* counts half.
- The *risk level* comes from the L2 use case the technique belongs to: the L2 of an existing rule
  with that technique, otherwise the closest L2 by tactic (shown as *Unmapped* with the closest
  matches). Without a risk level, 3 is used.
- The *driver boost* is 10 % per linked driver, at most 50 %, as on *Priorities*.

How to read the list:

- **Already covered**: a rule exists. These are listed last.
- **Data present, detection unproven**: the data is there, but the latest test of a rule for this
  technique was *Not detected* or *Logged*. It links to the rule.
- **Snoozed**: someone postponed the technique. Turn on **Show snoozed** to see them. A technique
  that does not occur in your environment at all is marked **Not applicable** with an
  [exception](#exceptions), which a second person confirms.

Filter by platform (remembered in your browser; *PRE* is off by default), threat driver and log
source. Click a technique to see which log source delivers each data component and why it is
ranked there, and the link to its ATT&CK page. **Create use case** opens the new rule form with the
technique, the suggested L2 use case and the log sources filled in.

![ATT&CK suggestions](screenshots/attack-suggestions.png)

#### Coverage gaps

**Coverage gaps** lists techniques with risk 4 or more (after the driver boost) that have no rule
yet. For each it shows the missing or partial data components and which log source would deliver
them: an existing one raised to its preset, or a new kind of log source.

Admins choose where the ATT&CK data comes from under *Settings → MITRE ATT&CK data*. **Offline**
uses the bundled data, which an admin updates by importing MITRE's `enterprise-attack.json`.
**Online** checks MITRE's GitHub repository once a day. The version in use is shown on the
*Suggestions* tab.

---

## 4. Build

### Use cases and rules

#### Browse and filter the catalogue

Open **Use cases**. Switch between two views at the top:

- **Tree**: the L1 and L2 use cases on the left, the selected use case on the right. Search finds
  use cases, rules and ATT&CK IDs.
- **Table**: all rules in one list with status, metrics, weight, log sources and drivers. Filter by
  status, risk, business driver, compliance source or driver, ATT&CK technique, system or a
  reference entry. Filters are part of the address, so you can bookmark or share a filtered view.

![Use cases](screenshots/use-cases.png)

#### L1 use case details

Click the name of an L1 use case in the tree to see its own page on the right; the arrow next to it
only folds the L1 open or closed. The L1 page shows the code, name, threat category, description
(Markdown), purpose and stakeholders, the business and compliance drivers it inherits from its L2
use cases, its key figures (L2 use cases and rules, weight, potential, coverage, implementation)
and a list of its L2 use cases with status, rule count and weight. Empty fields are left out; an
L1 without any details says *No description yet*, and analysts and admins get **Add details**.
**Edit use case** and **Add L2 use case** are on the same page. In the header of an L2 use case,
*L1 XX* links back to its L1, and an address with `?l1=XX` opens the L1 page directly.

![L1 use case details](screenshots/use-cases-l1.png)

The filters and the pickers for log sources, detection technologies and scopes all work the same
way: open one and start typing to search. Arrow keys move through the list, Enter picks the only
hit, Escape clears the search and then closes the list. In the pickers of a rule, a name that is
not in the list yet can be added with **Add "…"**.

Many values are links to a filtered view. For example, clicking a log source on a rule shows all
rules that use it, and clicking a threat actor shows all L2 use cases with that actor.

#### Create a use case or rule

Analysts and admins add to the catalogue with **New** on the *Use cases* page:

1. Choose **L1 use case**, **L2 use case** or **L3 rule**.
2. For an L1, enter a two-letter code and a name. For an L2, select its L1 first and enter a
   three-character suffix (for example `LAT` gives `AO-LAT`).
3. For a rule, select its L2 first. The rule code has the format `<L2>-NN`; extra parts may go
   before the number, for example `AO-ACC-WIN-AD-01`.
4. Click **Create**. A new rule starts in *Onboarding*. Set its metrics, log sources and status on
   the rule page that opens.

On an empty L2 use case, **Add first rule** does the same. To delete an L1 or L2, open **Edit use
case**; this only works when it has no children left. A rule is deleted under **More → Delete
rule** on its page (admins). Deleting a rule also deletes its checks, status changes and
configuration history. If systems are linked to it through an interview, the app lists them and
asks first.

#### Maintain a rule

Click a rule to open its page.

![Rule page](screenshots/rule-detail.png)

The header shows the rule's status and code, **Record check** and, for admins, **More** with
*Delete rule*. Until a rule is mapped to ATT&CK, has log sources and metrics and was
checked once, a **Next steps** box lists what is missing.

The left column shows the **metrics** (with weight, potential and the target implementation), the
inherited **drivers**, the latest **check** and the **lifecycle**. The right column holds the
details:

| Field | Use |
|---|---|
| **Rule name**, **Description**, **Comments** | Free text; description and comments support Markdown |
| **SIEM name** | The name the rule should have in the SIEM, built from the format an admin set (for example `MYCORP:AO-ACC-01:Detect Unauthorized Usage of Valid Accounts`). The copy icon right after it copies it, for every role |
| **ATT&CK techniques** | The techniques the rule detects. Used for ATT&CK coverage and test proposals |
| **SIEM rule IDs** | The ID or saved search name in the SIEM, separated by `;`. Links the rule to the SIEM inventory, alert counts and incident imports |
| **Log sources**, **Detection technologies**, **Scopes** | Picked from the lists under *Build → Log sources* and *Settings → Reference lists* |
| **Risk level**, **Target implementation** | Inherited from the L2 unless you set them here (see [Priorities](#priorities)) |
| **Verify every (days)** | Overrides the default check interval for this rule |
| **Onboarded on** | When the rule went live |

Everything on the rule page saves by itself: a field is saved when you leave it, or shortly after
you stop typing or dragging a slider. The bar under the rule name says *Saving…*, then *Saved · Undo*.
Undo puts the previous values back and stays offered until you edit again or leave the page; after
it the bar says *Restored the previous values*. A field the page cannot
save, such as an unknown ATT&CK ID or an empty name, is marked and the bar says *Not saved*
until you fix it or choose **Discard changes**.

That bar stays at the top of the window while you scroll. It shows the rule's status, its weight and
the date of the next check (marked when the last check found issues, the check is overdue or the rule
was never verified), next to **Record check** and **More**.

Fields that can come from elsewhere (*Verify every (days)*, *Risk level*, *Target implementation*)
say under them what applies when they are empty, for example *Inherited: 180 days from the
settings*. A value you enter replaces it; **Use inherited** clears it again.

Further down the page shows the rule's **tests** (which scopes are covered, open findings),
**output metrics** per month, **tasks** and the **configuration**.

![Rule lifecycle, output metrics and configuration](screenshots/rule-lifecycle.png)

#### Change the status

Status changes always go through a dialog, so the change log stays complete:

1. On the rule page (or the L2 detail), tick the **definition of done** items that are done. Each
   item records who ticked it and when.
2. Click **Change status** in the *Lifecycle* box.
3. Choose the new status under **To**.
4. Choose a **change driver**: *Environmental* (threat landscape, business change, regulation, IT
   infrastructure), *Operational* (red or purple teaming, incident lessons learned, threat hunting,
   tuning or false positives) or *Other*.
5. Add a **note** that says what happened and why, then click **Set to …**.

![Change status dialog](screenshots/change-status.png)

If the definition of done is not complete, the dialog lists what is missing and blocks the change
to *Operational*. Admins see an extra option to make it operational anyway, recorded as *DoD
skipped* in the change log.

The **Change log** below the checklist lists every status change of the use case. *History &
trends* lists the changes of all use cases.

#### Keep the rule configuration under version control

Each rule can keep a **JSON configuration**, for example the query, thresholds and owner. It works
like git, without needing git:

1. Open the **Editor** tab of *Configuration (JSON)* on the rule page, or **Upload** a `.json` file.
2. Edit the text. The editor checks that it is valid JSON; an empty text means no configuration.
3. Enter a **commit message** and click **Commit**.

Every commit is kept for good, with a revision number, a short hash, the author and the date.

- **History** lists all commits. From there you can show the **Diff** to the previous version,
  download a version as `.json`, add a **Tag** (for example `prod`) or **Restore** an older
  version. Restore adds a new commit with the old content, so nothing is lost.
- **Diff** compares any two versions.
- **Record check** tags the current version as `verified-<date>`.
- If someone else committed while you were editing, your commit is refused and a diff shows their
  change. Load the latest version, or merge by hand and commit on top.

When a git repository is connected, every commit is also pushed there (see
[Git repository](#git-repository)). Commits that came from git carry a *from git* badge.

#### Link drivers

1. Open an L2 use case in the tree and click **Edit drivers** (or use the drivers column in the
   table view).
2. Tick the business drivers and compliance requirements that apply, then click **Save**.

The rules and the L1 inherit the links. Each change is written to the audit log. The drivers
themselves are kept under *Settings → Business drivers* (see [What is where](#what-is-where)).

#### Edit several use cases at once

Analysts and admins can change several L2 use cases in one step from the tree:

1. Click **Select** next to the search on the *Use cases* page. Checkboxes appear in the tree.
2. Tick L2 use cases, or tick an L1 to select all its L2 use cases that are shown (search and
   filters apply).
3. Choose an action in the bar above the tree:
   - **Edit fields**: set the risk level or target implementation, and add or remove business
     drivers, compliance drivers and threat actors. Only what you change is applied.
   - **Change status**: the same change driver and note for all of them.
   - **Verify**: record one check for all of them.
4. After saving, the dialog lists how many use cases were changed and which were skipped, and why.

![Edit several use cases](screenshots/bulk-edit.png)

A status change is only applied where it is allowed: a use case whose definition of done is not
complete is skipped. Name and description are always edited one use case at a time.

#### Track work with tasks

Tasks keep track of work on a use case or rule, such as a review, tuning or a settings change.

1. Open a rule, or an L2 use case in the tree, and click **Add task** in the *Tasks* box.
2. Choose the **kind**, enter a **title** and, if you like, a **due date**, an **assignee** and a
   description (Markdown).
3. Click **Add task**.

Tick a task to mark it done, or untick it to reopen it. Click its title to read, edit or delete it.
Only the creator or an admin can delete a task.

**My work → All tasks** lists the tasks of all use cases and rules. Filter by status, assignee
(*Me*, *Nobody* or a person), kind and text. The figures at the top show the open tasks, the ones
assigned to you and the overdue ones; click one to filter. Your open tasks also appear under
[My work](#my-work).

![Tasks](screenshots/tasks.png)

### Detection requests

Detection requests are the to-do list that interviews produce. **Build → Detection requests**
lists them for all systems, and each system page lists its own. Filter by status, or search.

![Detection requests](screenshots/detection-requests.png)

The *Threats* column lists every threat a request covers. Its *Risk score* is that of its most
serious threat. Click a request to read its description. Then:

- **Create rule** opens the new rule form with the request title as the rule name. Pick the L2 use
  case it belongs to.
- **Change status** sets *Open*, *In progress*, *Implemented*, *Rejected* or *Not feasible*.
  *Rejected* and *Not feasible* need a reason. For *Implemented*, you can enter the code of the use
  case or rule that implements it.

The status is shared by all interviews of the system, so a re-interview keeps it.

### Log sources

**Build → Log sources** is the catalogue of everything that sends logs to the SIEM: what each
source delivers, who owns it, the rules that use it, its ATT&CK data components and the state of
its last check.

![Log sources](screenshots/log-sources.png)

- **New log source** adds one. Click a name to open its details, where you set the **owner**, its
  own check **interval** and **Details** (Markdown: collectors, network path, contacts, known
  limitations), see the check history, and **Rename** or **Delete** it.
- Renaming updates every rule. A log source that is still in use is only deleted after the app
  has listed the rules that use it and you confirmed.
- When a log source is overdue or its last check found issues, every rule that uses it shows a
  warning on its page, and its chip is marked ⚠ in the rule tables. Rule scores do not change.

How to check a log source is described under [Due checks](#check-a-log-source).

#### Configuration files

The **Configuration files** tab of a log source stores how it is set up: a Cribl pipeline, a
Sentinel data collection rule, an agent or system config. The **Config files** column of the log
source table shows how many each has and opens the tab.

![Configuration files of a log source](screenshots/log-source-config-files.png)

- **New file** asks for a name (unique within the log source), a **platform** (Cribl, Sentinel,
  Splunk, Agent / collector, System, Other), a **format** and an optional description. **Upload
  file** does the same with a file from your computer as the first version; the format is guessed
  from the file extension.
- Each file is versioned like a [rule configuration](#keep-the-rule-configuration-under-version-control): edit it in the **Editor** and
  **Commit** with a message, compare versions under **Diff**, set **Tags** and **Restore** an older
  version as a new one. When someone committed in between, your commit is refused with the changes,
  so nothing is overwritten.
- *JSON*, *YAML* and *XML* are checked before each commit, and a commit with a syntax error is
  refused. *Plain text* is not checked.
- **Edit details** renames a file or changes its platform, format or description; the change shows
  in its history. **Archive** hides a file and makes it read only; its history stays, and **Show
  archived** and **Restore file** bring it back. A log source holds up to 50 files.
- When a log source check is saved without issues, the current version of each file gets the tag
  `verified-<date>`, and the check history lists the versions that were checked.

#### Data components

What a log source delivers is described with MITRE ATT&CK **data components**, such as *Process
Creation* or *User Account Authentication*. They drive the [suggestions](#suggestions). Open a log
source and its **Data components** tab:

- The components are grouped by their former ATT&CK data source and can be searched and filtered
  (*Full or Partial*, *None*, *Changed*).
- Set each component to **Full** (all needed fields on all relevant systems), **Partial** (some
  systems or fields; counts half) or **None**, with an optional note, such as which systems are
  covered.
- **Start from preset…** applies the typical values of a kind of log source (Sysmon, Windows
  Security, EDR, Linux auditd, Entra ID, CloudTrail, firewall, proxy, DNS and more). It shows the
  changes first and either only fills components that are *None* or replaces all values. Every
  value stays editable.
- Changes stay in a draft until you click **Save mapping**. Admins and analysts can edit; the
  change is written to the audit log.

The **Data components** column of the log source table shows the share of *Full* and *Partial*
components and links to the suggestions for that source.

#### Import from DeTT&CT

**Import DeTT&CT file** reads a DeTT&CT data source administration file (YAML):

1. Choose the file. Assign each product in the file to a log source; products with the same name
   are assigned already.
2. Review the merge: new values are added and identical ones skipped. For each conflict, keep your
   value, take the imported one or keep the higher one (also as one choice for all).
3. Click **Import**. Nothing is written before that, and the import is audit-logged.

Data quality 3 or more counts as *Full*, 1 to 2.9 as *Partial*. The same import is under
*Settings → Import / Export*.

---

## 5. Verify

### Due checks

**Verify → Due checks** lists what has to be checked again. It has two tabs, **Rules** and **Log
sources**. The line at the top shows the verification health. The filter chips sort every rule into
exactly one state, with its count: *Issues found* (the last check found issues), *Overdue* (past
the due date), *Never verified* and *Due soon*. **Due within** sets how far ahead *Due soon* looks:
30 or 90 days. A rule whose last check found issues counts only there, also when it is past its
date, so the figures add up across Home and this page.
*Late* is *Overdue* and *Never verified* together, and the chips show it that way: *Late = Overdue +
Never verified*. It is the number on the *Due checks* entry of the menu.

![Due checks](screenshots/due-checks.png)

#### Check a rule

To record that a rule still works, for example after replaying logs:

1. Click **Record check** on the rule page, on the L2 detail in the tree or in the *Due checks*
   table.
2. Choose the **result**: *Works as expected* or *Issues found*. When you check several rules at
   once, no result is preselected and the dialog says how many of them failed their last check.
3. Add a note and, if the check was not today, the date. Click **Save verification**.

To record the same result for several rules, tick them in the *Due checks* table (the box in the
header ticks the shown rules; when the filter matches more, **Select all … matching** adds the rest)
and click **Record check for selected**. Each rule gets its own check; a rule that cannot be checked
is listed with the reason, the others are still recorded. **Cancel** keeps your selection.

To test a rule with an attack instead, use **Quick test** in the *Tests* section of the rule page
(see [Quick tests](#quick-tests)).
Only a check without issues moves the due date. The default interval of 180 days is shown under
*Settings → General → Verification intervals*; a rule can set its own under **Verify every (days)**.

#### Check a log source

Rules only work when their logs arrive complete and unfiltered. Open the **Log sources** tab, or
**Record check** in the details of a log source, and set each of the four items to *OK*, *Issues found* or
*Not applicable*, with a note where needed:

| Check | What to look at |
|---|---|
| **Log intake** | Events arrive in the SIEM, complete and on time |
| **Configuration** | Source and collector are configured as documented |
| **Filtering** | Filters and parsers drop nothing the rules need |
| **Responsibilities** | Owner and contacts are known and up to date |

The *Configuration* item lists the current version of each [configuration
file](#configuration-files). A check without issues tags each of them `verified-<date>`.

As for rules, only a check without issues moves the due date. Admins set the default interval under
*Settings → General → Verification intervals*; each log source can set its own in its details.

### Campaigns

A purple team **test** checks whether rules really detect an attack. Each test covers one ATT&CK
technique and is linked to one or more rules and the **scopes** it covered. A **campaign** groups
the tests of one scenario.

**Verify → Campaigns** lists the campaigns with their progress, results and whose turn it is. The
tabs at the top lead to the [quick tests and the test library](#quick-tests-and-the-test-library).
Red team accounts only see the campaigns they are assigned to.

#### Plan a campaign

1. Click **New campaign**.
2. Enter a name, the planned start and end, a description and the **red team accounts** that take
   part (an admin creates them under *Settings → Users*). Click **Save**.
3. Add tests:
   - **Add from use cases**: choose L2 use cases. The app proposes one test per ATT&CK technique of
     their rules, uses a library template for that technique if there is one, and asks which
     scopes each test covers.
   - **Add test**: enter title, technique, description, procedure, expected detection,
     prerequisites, cleanup and tags, or start from a library template. Link the rules and choose
     the covered scopes. After saving, the campaign stays open with the new test selected.
4. Choose the **collaboration** mode:
   - *Hidden*: the red team sees the blue team's results and comments only after the campaign is
     closed (a blind test).
   - *Open*: the red team sees them at once.

   You can change the mode later on the **Team & collaboration** tab.
5. Click **Start campaign**. Results can only be entered while a campaign is running.

The campaign page shows figures at the top: progress (share of closed tests, and how many are ready
to close), *Detected*, *Alerted only*, *Missed* (with the number only *Logged*) and how many tests
wait for the red or the blue team. Below are four tabs:

- **Tests**: the tests grouped by ATT&CK tactic. Filters: *Red's turn*, *Blue's turn*, *Ready to
  close*, *No rule*, *Gaps* and **Filter by tag**. Click a test to open a side panel with the
  current round, the red team's notes, earlier rounds, **Start round n**, **Edit test** and
  **Delete test**.
- **Result matrix**: one column per tactic, one tile per technique, coloured by the result. Tests
  without a rule carry a warning.
- **Team & collaboration**: the red team accounts, the collaboration mode, **Edit** and **Delete**.
- **Activity**: the latest entries of all tests.

**Copy as follow-up** creates a planned campaign with the same tests, rule links, tags and red
team accounts, without results. It links back to the original.

![Purple team campaign](screenshots/purple-team-campaign.png)

#### Tags

Tags are free labels such as `Q4`, `APT29` or `needs tuning` on campaigns, tests (in a campaign or
quick tests) and test library templates. Type a tag and press Enter; the app suggests tags already
in use. Tags are case-insensitive (`edr` and `EDR` are one tag), up to 40 characters, and an item
can have up to 20.

- **Where to set them**: in the campaign and test dialogs, on the test page (also when the test is
  closed; anyone who can see a test can change its tags) and in **Save to library**, which now
  opens a small dialog with the test's tags to adjust before saving.
- **Filter**: the campaign list, the *Tests* tab of a campaign, quick tests and the test library
  have a tag filter. Picking several tags shows the items that have all of them.
- **Copying**: tags travel with the item: from a template to a new test (editable before saving),
  from a test to the library, and from a campaign and its tests to a follow-up. A campaign's tags
  are not added to its tests.
- Changes to a test's tags appear in its **History**.
- **Tools**: there is no separate tools field. Name the tools a test uses as tags such as
  `tool:Mimikatz` or `tool:Atomic Red Team`, so you can filter on them. When updating from a
  version that still had the field, each tool listed there became such a tag; text that did not
  fit as tags was added to *Prerequisites and cleanup*.

![Tags on a campaign and its tests](screenshots/campaign-tags.png)

#### Delete a test

**Delete test** is in the test's side panel on the campaign and in the header of the test page.
It deletes the test with its rounds, comments and attachments, after a confirmation. A test can
only be deleted while it has no blue team result, is not closed and its campaign is not closed.
Admins and analysts see the button greyed out with the reason in those cases; red team accounts
can delete their own tests that were not run yet. Quick tests are deleted the same way.

#### Run tests in rounds

Every test runs in one or more **rounds**. Each round has two halves:

1. **Red team: Record execution.** Executed or not executable, start and end time, what was
   executed and notes (Markdown). The **sources** and **targets** (hosts with an address) are free
   text.
2. **Blue team: Outcome.**

   | Result | Meaning | Effect |
   |---|---|---|
   | **Blocked** | The attack was prevented | Counts as a check of the covered scopes |
   | **Alerted** | A rule fired | Counts as a check of the covered scopes |
   | **Logged** | The events are in the SIEM, but nothing fired | Becomes a finding |
   | **Not detected** | Nothing was seen | Becomes a finding |

   On the test page the outcome control reads *Blocked · Alerted · Logged · None · N/A*. *None* is
   *Not detected*; *N/A* is set by itself when the red team marked the round not executable. For
   *Blocked* and *Alerted*, add the detection time (the app shows the **time to detect**) and the
   detecting technologies. Under **Detection rules**, set *hit*, *no hit* or *not set* for each
   linked rule. That is for information: the result decides the check and the finding. Files can
   be attached to both halves.

The test page shows the latest round in three columns: **Run** (timeline, sources, targets,
expected detection, earlier rounds), **Red team** (description, technique, operator guidance with
a **Copy** button, execution) and **Blue team** (outcome, notes, rule hits and **Evidence**). The
blue team saves its column with **Save outcome**. A bar above the columns shows whose turn it is:
*your turn* for whoever records the next step, *up next* for everyone else.

If the result is a finding, fix the rule and click **Start round n** to test again. Comments
(Markdown) and all changes appear in the test's **History** and on the campaign's **Activity** tab.

#### Edit a test and hand a round back

As long as a test is open (also after it was reopened), **Edit test** in the header of the test
page changes everything about it: title, technique, description, procedure, expected
detection, prerequisites, cleanup, rules and scopes. The change and the old values are kept in the
**History**. Admins and analysts can always edit an open test; the red team can edit the tests it
created, also after a result, but not their rule links.

To correct a round that is already further along, use the stepper above the columns: click
*Red team* or *Blue team* to jump to that side and open its form. Admins and analysts also have:

- **Back to red**: sets the latest round's execution back to *not run* and clears the outcome, so
  the red team records it again. Its times and notes stay as a draft.
- **Back to blue**: clears only the outcome; the blue team's notes, detections and rule hits stay
  as a draft.

Both only work on the latest round of an open test in a running campaign and are recorded in the
history. *Back to blue* names the outcome that was cleared; *Back to red* does not, so a hidden
campaign stays blind.

![Test page with Edit test, Back to red and Back to blue](screenshots/test-edit-back.png)

![Test with two rounds](screenshots/test-rounds.png)

A successful result counts as a check of the covered scopes of each linked rule, for the rule's
check interval. A rule counts as **verified by tests** when every one of its scopes is covered;
the check then appears on the rule page, marked *from test*.

Red team members can add their own tests while the campaign is running. These are marked *created
by the red team* until an analyst links the rules (filter **No rule**).

#### Close tests and the campaign

- **Close test**: once red and blue are done (the latest round has an outcome, or the red team
  marked it not executable), an admin or analyst closes the test. A closed test is locked: no new
  rounds, changes, files or comments. **Reopen test** unlocks it. Both are recorded in the history
  and the audit log.
- **Close campaign**: when every test's latest round is finished. Tests that still wait for an
  execution or a result are listed and block the close. With *Hidden* collaboration, the red team
  now sees the blue team's results. Tests of a closed campaign count as closed. **Reopen** brings
  a campaign back to running.

### Quick tests and the test library

#### Quick tests

For a single test without planning, use **Verify → Campaigns → Quick tests → New quick test**, or
**Quick test** in the *Tests* section of a rule page. Execution and result are
recorded at once. A failed quick test without a linked rule becomes a finding of the technique
itself (*No rule covers technique …*). Quick tests can be closed like campaign tests.

#### Test library

**Verify → Campaigns → Test library** holds reusable test scripts: title, technique, procedure,
expected detection, prerequisites, cleanup and [tags](#tags). Create one with **New
template**, or use **Save to library** on an existing test (a dialog lets you adjust the tags
first). A test made from a template is a copy, so changing the
template later does not change existing tests.

### Findings

**Verify → Findings** lists every rule, or technique without a rule, whose latest test was *Logged*
or *Not detected*. A finding closes when a later test succeeds. If it cannot be fixed soon, click
**Accept risk** to ask for an [exception](#exceptions). Once approved, the finding no longer counts
as open until the end date; a later failed test opens it again.

![Findings](screenshots/findings.png)

---

## 6. Measure

### Output metrics

Output metrics show what rules produce in practice: per rule and month the **alerts**,
**incidents**, **false positives** and, optionally, **false negatives** (attacks missed and found
later). **Output metrics** shows the monthly totals, the false positive rate and the rules with the
most false positives. Tuning those first cuts the most noise.

![Output metrics](screenshots/output-metrics.png)

#### Fill the output metrics

There are four ways:

1. **By hand**: in the *Output metrics* box of a rule page, click **Add** or **Edit** for a month.
2. **CSV import**: **Import incidents or figures** on *Output metrics* (or *Settings → Import /
   Export*). The file has the columns `rule, period, alerts, incidents, false_positives,
   false_negatives, note`, with the period as `YYYY-MM`, separated by commas or semicolons. Click
   **Check** first: a file with any error imports nothing. Existing months are overwritten.
   **Export CSV** downloads the current numbers in the same format.
3. **Incident export from Microsoft Sentinel or Defender XDR**, see below.
4. **SIEM push**: the SIEM sends the counts through the API (see *SIEM integration* in the
   README).

#### Import an incident export

1. Export the incident list from Sentinel or Defender XDR as CSV, one row per incident. The columns
   `Name`, `Incident ID`, `Created on` and `Classification` are used; others are ignored.
2. Under *Settings → Import / Export*, in **Import incident export**, choose the file and click
   **Check and preview**.
3. Review the preview: the incidents in the file, how many matched a rule, the new or changed months
   (before → after) and the ignored incidents.
4. Click **Apply to … months**.

**How an incident is matched to a rule.** By its name, in this order:

- the whole name is the rule's code, one of its SIEM rule IDs or its SIEM name; or
- a part of the name, such as `IA-LNX-01` in `ACME:IA-LNX-01:Password Spray`, is the code or a SIEM
  rule ID; or
- the name starts with the rule's SIEM name.

Unmatched incidents are listed. Add the ID used in their name as a **SIEM rule ID** on the right
rule to count them next time.

**How incidents are counted**, per rule and month of *Created on* (UTC):

- alerts = the matched incidents;
- incidents = those classified *true positive*;
- false positives = those classified *false positive*;
- *benign positive* and unclassified incidents count as alerts only;
- false negatives and notes stay as they are.

The incident ID is the key, so importing the same or an overlapping export again recounts the
month instead of adding twice, and later classifications correct earlier numbers. A month that was
entered by hand is replaced by the recount; the preview shows before and after. Imported incidents
themselves are not part of the JSON export.

### History & trends

**History & trends** shows how the SOC develops over time.

![History and trends](screenshots/history-trends.png)

- **Snapshots** freeze all scores, statuses and counts. One is taken automatically every month
  (an administrator can change the schedule). Click **Take snapshot** to add one with a label, for
  example *Before Q4 purple team*.
- **Control metrics** show the trend of each key figure since the first snapshot, as charts or as
  a table.
- **Compare** two snapshots, or a snapshot with today, to see which rules changed, were added or
  removed.
- The **Change log** lists all status changes, filterable by change driver.

### Reports & exports

**Measure → Reports & exports** collects every download. Imports are under
[Settings → Import / Export](#import--export).

![Reports and exports](screenshots/reports.png)

| Download | What it contains |
|---|---|
| **Management report (PDF)** | Key figures, the SOC score trend, detection per L1, top priorities, driver coverage, ATT&CK coverage per tactic, the noisiest rules and overdue checks. Also on Home |
| **Catalogue for Excel (.xlsx)** | The classic MaGMa UCF Tool sheets (L1 UC, L2 UC, L3 UC, Drivers, References) with their formulas, plus extra columns on the right for fields only the app has, such as status and check dates |
| **Full export (JSON)** | The catalogue with checks, status changes, output metrics and the full configuration history, for reporting and other tools. It cannot be imported again; to be able to restore, back up the database |
| **ATT&CK Navigator layer** | The best rule weight per technique as a score, for the MITRE ATT&CK Navigator |
| **Output metrics (CSV)** | Alerts, incidents, false positives and false negatives per rule and month, in the format the import reads |
| **Exceptions register (PDF, CSV)** | Every exception that was valid on at least one day of the period you choose, with reason, controls, risk owner, name and checksum of the proof, approver and status today. *Include closed and revoked* is on by default |
| **Interview reports (PDF)** | The threat model of one system; download it from the interview with **Export PDF** |

In the Excel export, text that starts with `=` is written as text, never as a formula. The L2
columns for business driver and policy / regulator hold one value each, as in the classic tool:
the export writes the first link there and every link in the extra columns *All business drivers*
and *All compliance drivers*.

---

## 7. Settings

### What is where

All setup and administration is under **Settings** at the bottom of the menu. Each role sees only
the sections it may open: users, single sign-on and the *General* sections are for admins, the
audit log also for auditors. Auditors can read the other sections but not change them.

![Settings: STRIDE mapping](screenshots/settings.png)

| Group | Section | What you do there |
|---|---|---|
| **General** | **SIEM name of rules** | The format of the SIEM name, such as `$companyName:$ucID:$ucName`, with your own variables (`companyName = MYCORP`). Built-in: `$ucID`, `$ucName`, `$l2ID`, `$l1ID`; unknown names stay as they are. Default: `$ucID:$ucName` |
| | **MITRE ATT&CK data** | Offline (bundled data, updated by importing `enterprise-attack.json`) or online (checked daily) |
| | **Verification intervals** | The check interval of rules (read-only, set by the administrator) and the default interval for log source checks |
| | **Evidence storage** | The space used by interview evidence files |
| **Framework** | **Business drivers** | **New business driver**, **New compliance source** (for example *ISO 27001*) and **Add requirement**. Shows the coverage of each driver and marks gaps. Deleting a linked driver lists the use cases that lose it first |
| | **Risk owners** | Who can carry the risk of an exception, and who is suggested for which gap. See [Risk owners](#risk-owners) |
| | **STRIDE mapping** | Which L2 use cases each STRIDE category proposes in interviews, the **proposal threshold** (1–25) and the **log source filter**. Lists L2 use cases no category proposes. **Restore default mapping** resets it |
| | **Reference lists** | Threat actors (for L2 use cases), detection technologies and scopes (for rules). Each entry shows where it is used. Renaming updates every rule; deleting an entry in use asks first. Log sources are under *Build → Log sources* |
| **Data exchange** | **Import / Export** | Excel import, DeTT&CT import, incident export and output metrics CSV, the git repository and, where enabled, demo data. See below |
| | **Integrations** | **API tokens** for the SIEM (*SIEM push only*, *Read only* or both), the SIEM rule inventory, SIEM rules without a use case (with suggestions by ATT&CK technique) and rules disabled in the SIEM but operational in the app |
| **Access** | **Users** | **Add local user** with a role, change roles, disable or delete accounts, reset passwords and two-factor login. Red team accounts have an end date: fixed, or the end of their campaigns. Single sign-on accounts get their role from the identity provider |
| | **Single sign-on** | See [Single sign-on](#single-sign-on) |
| | **Audit log** | Every change with old and new values, imports, settings changes and the client address; filter by user and action, sign-ins on request; the filters are kept in the address, so a filtered view can be shared, and rule IDs link to the rule |

### Risk owners

**Settings → Risk owners** lists the people or roles who may carry a risk, with department and
email. They are contacts and need no account; Vulcan UCF does not write to them. Admins and
analysts change the list, auditors read it.

Under **Suggested risk owner** you set who a new [exception](#exceptions) starts with: one per L1
use case (for findings and rules), one per compliance source, and one for everything else. For a
threat the business owner of the system is suggested, for a log source its owner. The requester
can always choose someone else.

An owner that an exception names is only deactivated, never deleted, and exceptions keep the name,
department and email they were sent with.

### Import / Export

#### Excel workbook

**Import from Excel** reads the classic **MaGMa UCF Tool** layout, also from the original tool:

1. Choose the workbook and the mode. **Merge** adds and updates by code. **Replace** (admins only)
   also removes everything that is not in the file.
2. Click **Preview** to see what would be new, changed, unchanged or removed, with notes per row.
   Nothing is saved yet.
3. Click **Import** (**Import and replace** in *Replace* mode).

The import follows the same rules as the app:

- A use case only becomes *Operational* when its definition of done is complete (admins may skip
  this, which is logged). Every status change goes to the change log.
- Check dates in the future are refused, and the importing user is recorded as the checker.
- The business driver and policy / regulator columns and the *All business drivers* / *All
  compliance drivers* columns are all linked. An unknown code is a warning in the preview.
- Workbooks that unpack to more than 200 MB are refused.

The export is under [Reports & exports](#reports--exports).

#### Other imports

- **DeTT&CT**: see [Import from DeTT&CT](#import-from-dettct).
- **Incident export** and **output metrics CSV**: see [Output metrics](#fill-the-output-metrics).
- **Demo data** (only when the administrator allows it): replaces the data with generated sample
  data. This deletes the check, lifecycle and configuration history, so it is not for production.

#### Git repository

When the administrator has connected a git repository, this section shows its state and admins can
**Sync now**.

- Every configuration commit is pushed as a real git commit to `usecases/<L1>/<L2>/<L3>.json`.
  Tags become `<code>/<tag>`, for example `AO-CRE-01/verified-2026-11-13`.
- Configuration files of log sources go to `logsources/<log source>/<file name>`, for example
  `logsources/firewall/cribl-paloalto.json`. Renaming or archiving a file moves or removes it with
  a commit; restoring it puts it back.
- With two-way sync, changes that people push to those files are read back into the app as new
  commits, marked *from git*.
- Changes that could not be taken over (a conflict, invalid JSON, YAML or XML, an unknown path) are
  listed here.

### Single sign-on

Admins set up sign-in through Microsoft Entra ID or another OpenID Connect provider under
*Settings → Single sign-on*, in four steps:

1. **Information for your IAM team.** The redirect URI, flow, scopes and roles the identity
   provider needs. **Copy as text for a ticket** puts it all into one text.
2. **Connection.** For *Microsoft Entra ID*, enter the directory (tenant) ID, the application
   (client) ID and the client secret. For another provider, enter the issuer URL instead. **Check
   connection** shows whether the provider is reachable and the ID and secret work.
3. **Roles.** Map the provider's app roles or groups to admin, analyst or auditor, and choose
   whether people without a match get no access or a default role. Red team accounts are always
   local.
4. **Test and turn on.** **Test sign-in** signs you in at the provider and shows what it sent and
   which role that gives, without creating an account. Then turn on the sign-in button and save.

After that the sign-in page shows *Sign in with Microsoft* (or your own label). Accounts are
created at the first sign-in, and their role follows the provider at every sign-in. The client
secret is stored encrypted and never shown again. When single sign-on is set in the server's
environment, this section only shows those values. The steps for your IAM team in Entra ID are in
the README.

---

## 8. Common questions

**Why does my rule not count towards the SOC score?**
Only rules in *Operational* or *Maintenance* with effectiveness, implementation and coverage set
get a score, and only under an applicable L1. The *Next steps* box on the rule page says what is
missing.

**Why can I not set a use case to Operational?**
Its definition of done is not complete. Tick the missing items on the rule or L2 page, or ask an
admin to skip the check.

**Why is a rule overdue although we tested it in a campaign?**
A test counts as a check only when every scope of the rule is covered by a successful result
(*Blocked* or *Alerted*) within the check interval. The *Tests* box on the rule page shows which
scopes are still open.

**Why were incidents ignored by the incident import?**
Their name does not contain the rule's code, a SIEM rule ID or the SIEM name. Add the ID used in
the incident name as a **SIEM rule ID** on the rule and import the file again.

**Why are there no suggestions on the ATT&CK page?**
Suggestions need data components on your log sources. Open a log source under *Build → Log
sources*, then its *Data components* tab, and use **Start from preset…**.

**Can I undo a configuration change?**
Yes. In *Configuration → History*, click **Restore** on the old version. This adds a new commit
with the old content.

**Where is the history of a status change?**
In the *Change log* of the use case and, for all use cases, on *History & trends*. Every other
change is in the audit log (*Settings → Audit log*).

**Where did a page go after the menu changed?**
Old links still work and lead to the new place. Verification is now *Verify → Due checks*, detection
gaps are *Verify → Findings*, the dashboard is *Home*, and administration, drivers, reference lists
and import / export are sections of *Settings*.
