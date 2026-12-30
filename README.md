# Vulcan UCF

Vulcan UCF is a web application for the FI-ISAC **MaGMa Use Case Framework** (UCF). It keeps the
SIEM use case catalogue of a security operations centre (SOC) in one place:

- what the SOC wants to detect (L1 and L2 use cases) and the detection rules that do it (L3);
- how well each rule works, and when it was last checked;
- which business risks and compliance duties each rule serves;
- where detection is still missing, and what to improve next.

It runs as one Docker container with SQLite or PostgreSQL, in English, German and Dutch.

![Home](docs/screenshots/home.png)

> **Using the app?** The [user guide](docs/user-guide.md) explains the concepts and every workflow
> step by step, with an *I want to …* table for quick answers.
> **Running the app?** This README covers installation, configuration, sign-in and operations.

## Contents

- [What it does](#what-it-does)
- [Screenshots](#screenshots)
- [Quick start with Docker](#quick-start-with-docker)
- [Configuration](#configuration)
- [Users, roles and sign-in](#users-roles-and-sign-in)
- [Integrations](#integrations)
- [Languages](#languages)
- [Operations](#operations)
- [Security notes](#security-notes)
- [Development](#development)
- [API](#api)
- [Project layout](#project-layout)

## What it does

The menu follows the life of a use case: plan what to detect, build it, verify that it works and
measure the result.

| Menu | What you get | Guide |
|---|---|---|
| **Home**, **My work** | Key figures and a *Needs attention* list; one list of everything open (checks, tasks, detection requests, findings, exceptions) for you or the team | [Getting started](docs/user-guide.md#1-getting-started) |
| **Plan** | **Threat modelling**: STRIDE interviews with business owners per system and component, risk grid, use case board, detection requests, PDF and owner sign-off. **Priorities**: rules sorted by gap to target × risk × driver boost. **Exceptions**: a register of gaps accepted until a date, with risk owner, proof, second-person approval and PDF/CSV for auditors. **ATT&CK coverage**: heatmap, use case suggestions from your log sources' data components, coverage gaps, Navigator layer | [Plan](docs/user-guide.md#3-plan) |
| **Build** | **Use cases**: the L1 / L2 / L3 catalogue with an L1 detail page, effectiveness, implementation and coverage per rule, lifecycle with definition of done, JSON rule configuration with git-like history, bulk edit, tasks. **Detection requests** from interviews. **Log sources** with owners, Markdown details, versioned configuration files (Cribl, Sentinel, agents …), ATT&CK data components and DeTT&CT import | [Build](docs/user-guide.md#4-build) |
| **Verify** | **Due checks** for rules and log sources. **Campaigns**: purple team tests in rounds with red and blue team, editable and deletable while open, rounds handed back to red or blue, tags with filters, quick tests, a test library and limited red team accounts. **Findings**: attacks that were only logged or missed | [Verify](docs/user-guide.md#5-verify) |
| **Measure** | **Output metrics**: alerts, incidents and false positives per rule and month, from CSV, Microsoft Sentinel / Defender XDR incident exports or a SIEM push. **History & trends** from snapshots. **Reports & exports**: PDF management report, classic MaGMa Excel, JSON, Navigator layer | [Measure](docs/user-guide.md#6-measure) |
| **Settings** | Business and compliance drivers, risk owners, STRIDE mapping, reference lists, Excel and DeTT&CT import, SIEM API tokens and rule inventory, two-way git sync, users, single sign-on (OIDC, Entra ID), audit log | [Settings](docs/user-guide.md#7-settings) |
| **Help** | The user guide inside the app, with search; an ⓘ next to every score and rating with a short explanation and formula; a **?** next to each page title (or the **?** key) opens the matching section in a panel beside the page | [Help and explanations](docs/user-guide.md#help-and-explanations) |

## Screenshots

All screenshots use the generated demo data. The [user guide](docs/user-guide.md) has more.

| | |
|---|---|
| **Use cases**: the catalogue as a tree, with the L2 detail and its rules<br>![Use cases](docs/screenshots/use-cases.png) | **Rule page**: metrics, weight, drivers, checks and details<br>![Rule page](docs/screenshots/rule-detail.png) |
| **Threat modelling**: STRIDE questions per component, rated on a risk grid<br>![Threat modelling](docs/screenshots/threat-modelling.png) | **Use case board**: what the use case team has to do for a system<br>![Use case board](docs/screenshots/use-case-board.png) |
| **ATT&CK coverage**: techniques coloured by the best rule weight<br>![ATT&CK coverage](docs/screenshots/attack-coverage.png) | **Due checks**: rules and log sources to check again<br>![Due checks](docs/screenshots/due-checks.png) |
| **Purple team campaign**: tests with red team execution and blue team outcome<br>![Purple team campaign](docs/screenshots/purple-team-campaign.png) | **Output metrics**: alerts and false positives per month<br>![Output metrics](docs/screenshots/output-metrics.png) |

## Quick start with Docker

```bash
cp .env.example .env
# required: the app refuses to start without a strong SECRET_KEY
echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')" >> .env
docker compose up -d --build
```

Open http://localhost:8080 and sign in as `admin`. Either set `ADMIN_PASSWORD` in `.env` before the
first start, or read the generated password from the log:
`docker compose logs vulcanucf | grep "generated password"`.

On first start the database is created, migrated and filled with the default MaGMa catalogue
(12 L1 + Weaponization (not applicable), 62 L2, 169 L3, reference lists, business drivers). Data is
stored in the `magma-data` volume (`/data` in the container; the name is from before the rename
to Vulcan UCF and stays so existing installations keep their data).

To look around with sample content, add `DEMO_DATA=true` to `.env` before the first start (see
[Demo data](#demo-data)).

Release images are built for version tags and published as `ghcr.io/s0mberlain/vulcanucf`. To
build from a checkout with the version shown in the app, use `scripts/build.sh up -d` instead of
`docker compose up -d --build` (see [Versions and updates](#versions-and-updates)).

## Configuration

All settings are environment variables, read from `.env` by Docker Compose.
[.env.example](.env.example) lists every variable with its default and an explanation. The most
important ones:

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | – (required) | At least 32 characters. Encrypts TOTP secrets and the SSO client secret, signs the SSO state cookie |
| `BASE_URL` | `http://localhost:8080` | Public URL (SSO redirect, webhook, HSTS with `https://`) |
| `VULCAN_PORT` | `8080` | Host port for Docker Compose (`MAGMA_PORT` still works) |
| `DATABASE_URL` | `sqlite:////data/magma.db` | SQLite file or `postgresql+psycopg://…` |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / generated | First admin, created only when no users exist |
| `LOCAL_LOGIN_ENABLED` | `true` | Turn off local passwords when SSO is used |
| `SESSION_HOURS` / `SSO_SESSION_HOURS` | `12` / `8` | Session length |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | `5` / `15` | Account lockout |
| `LOGIN_IP_MAX_FAILURES` / `LOGIN_IP_WINDOW_MINUTES` | `20` / `15` | Failed sign-ins per client address |
| `MIN_PASSWORD_LENGTH` | `12` | Local passwords |
| `DEFAULT_VERIFICATION_DAYS` | `180` | Check interval of operational rules, unless a rule sets its own (shown under *Settings → General*) |
| `RISK_TARGETS` | `1=0.4,2=0.5,3=0.6,4=0.75,5=0.9` | Target implementation per risk level |
| `DRIVER_LOW_COVERAGE` | `0.3` | Threshold for "low coverage" of a driver |
| `UPDATE_CHECK` / `UPDATE_CHECK_REPO` | `true` / `s0mberlain/VulcanUCF` | Daily check for a newer release, see [Versions and updates](#versions-and-updates) |
| `HELP_URL` | – | Link to your own documentation (for example a wiki page), shown on the *Help* page next to the built-in user guide; only `http(s)://` links |
| `SNAPSHOT_SCHEDULE` | `monthly` | Automatic snapshots: `off`, `daily`, `weekly`, `monthly` |
| `DEMO_DATA` / `ALLOW_DEMO_DATA` / `DEMO_SEED` | `false` / `false` / `42` | Demo data on first start / offer it under *Settings → Import / Export* |
| `MAX_BODY_MB` | `25` | Largest request body |
| `EVIDENCE_MAX_TOTAL_MB` | `2048` | Total size of interview evidence files (0 = no limit) |
| `OIDC_*` | off | Single sign-on from the environment instead of the app, see [Single sign-on](#single-sign-on-oidc) |
| `GIT_*` | off | Git repository for rule configurations, see [Git repository](#git-repository-optional) |
| `DB_*` | see below | PostgreSQL pool and timeouts, see [PostgreSQL](#postgresql) |

## Users, roles and sign-in

### Roles

| Role | Can |
|---|---|
| admin | everything, incl. users, settings, mappings and deletes |
| analyst | read and edit use cases, drivers, reference lists, systems and interviews; run purple team tests (blue team) |
| auditor | read everything incl. the audit log, no changes |
| red_team | local accounts with an end date: only the purple team campaigns they are assigned to; they record the execution of tests and see the blue team's results once the campaign is closed (or at once when the campaign is open for collaboration) |

Admins manage local accounts under *Settings → Users* (create, disable, reset password or
second factor). The **audit log** (*Settings → Audit log*, admins and auditors) records
sign-ins, every change with old and new values, imports, settings changes and the client address.

### Single sign-on (OIDC)

Admins set up SSO in the app under *Settings → Single sign-on*, in four steps:

1. **Information for your IAM team**: the redirect URI (`<BASE_URL>/api/auth/oidc/callback`),
   flow, scopes and roles the identity provider needs. *Copy as text for a ticket* puts it all
   into one text for whoever manages your IdP.
2. **Connection**: *Microsoft Entra ID* needs only the directory (tenant) ID, the application
   (client) ID and the client secret. *Other OpenID Connect provider* (Keycloak, Okta, ADFS,
   Authentik …) takes the issuer URL instead. *Check connection* loads the discovery document
   and signing keys and tries the client ID and secret (with a client credentials request).
3. **Roles**: map IdP app roles or groups to admin / analyst / auditor (red team accounts are
   always local). People without a match get no access, or a default role.
4. **Test and turn on**: *Test sign-in* signs in at the IdP and shows the claims it sends and
   the role they give, without creating an account (it also works before SSO is turned on).
   Then tick *Show "Sign in with …" on the sign-in page* and save.

The client secret is stored encrypted with `SECRET_KEY` and never shown again; `vulcanucf
rotate-secret` re-encrypts it together with the TOTP seeds. Users are created on first login and
their role follows the IdP on every login. Local login keeps working unless
`LOCAL_LOGIN_ENABLED=false`, so an admin can always get in. Refused sign-ins are logged with the
reason by `vulcan.oidc` (`docker compose logs vulcanucf`); settings changes and test sign-ins are in
the audit log.

**Set up in the environment instead.** When `OIDC_ISSUER` is set, the `OIDC_*` variables apply
(see `.env.example`) and the page only shows them, read-only. That suits setups kept in
infrastructure code; remove `OIDC_ISSUER` to manage SSO in the app again.

To try it locally: `docker compose --profile keycloak up -d` starts a Keycloak on port 8081 with
the users alice / bob / carol (admin / analyst / auditor, password `<name>-password`); use the
Keycloak values from `.env.example`.

#### Microsoft Entra ID (Azure AD)

What your IAM team does in the Entra admin center (the page's ticket text lists the same):

1. **Register the app.** *App registrations* → *New registration*. Supported account types:
   *Accounts in this organizational directory only*. Redirect URI: platform **Web**,
   `<BASE_URL>/api/auth/oidc/callback`. It must match `BASE_URL` exactly (Entra answers
   `AADSTS50011` otherwise) and must be `https://` except on `localhost`.
2. **Client secret.** *Certificates & secrets* → *New client secret*. Its **Value** (not the
   Secret ID) goes into *Client secret* on the page. Note the expiry date: SSO stops working when
   it expires.
3. **Permissions.** *API permissions* needs Microsoft Graph `User.Read` (delegated, there by
   default). *Grant admin consent* so users are not asked on first sign-in.
4. **Roles**, one of:
   - **App roles (recommended).** *App roles* → create one per app role, e.g. with the values
     `Vulcan.Admin`, `Vulcan.Analyst` and `Vulcan.Auditor` (member type *Users/Groups*). Then
     *Enterprise applications* → the app → *Users and groups* → assign people or groups to them.
     They arrive in the `roles` claim with readable names and without a size limit. Assigning
     groups (rather than single users) needs Entra ID P1 or P2.
   - **Security groups.** *Token configuration* → *Add groups claim* → *Security groups* (or only
     *Groups assigned to the application*), ID token: *Group ID*. The `groups` claim holds group
     **object IDs**, so map those. For users in more than 200 groups Entra leaves the claim out;
     the app then asks Microsoft Graph (`checkMemberGroups`, needs only `User.Read`) which of the
     mapped groups they are in.
5. Optional: *Enterprise applications* → the app → *Properties* → *Assignment required* = *Yes*,
   so Entra refuses everybody not assigned to the app before they reach it.

The tenant ID can also be a verified domain (`contoso.onmicrosoft.com`). The multi-tenant
endpoints `common`, `organizations` and `consumers` would let in accounts of any Entra ID tenant,
so the app refuses them. The user name is the `preferred_username` (usually the UPN, e.g.
`jana.doe@example.com`); accounts are matched by the token's subject, so a renamed UPN keeps its
account. The same setup in the environment:

```bash
BASE_URL=https://vulcan.example.com
OIDC_ISSUER=https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0
OIDC_CLIENT_ID=<Application (client) ID>
OIDC_CLIENT_SECRET=<client secret value>
OIDC_SCOPES=openid profile email User.Read
OIDC_ROLE_CLAIM=roles
OIDC_ROLE_MAP=Vulcan.Admin=admin,Vulcan.Analyst=analyst,Vulcan.Auditor=auditor
```

### Two-factor login

Local accounts can turn on a TOTP second factor under *Account* (click your name in the
sidebar): scan the QR code with any authenticator app, confirm a code, and save the eight
one-time recovery codes. The secret is stored encrypted with `SECRET_KEY`. To change that key,
set the new one and run `vulcanucf rotate-secret --old <previous key>` once, otherwise existing
second factors stop working (an admin can also reset them under *Settings → Users*). SSO accounts use the
second factor of the identity provider.

### Resetting a password

`ADMIN_PASSWORD` is only used on the very first start, to create the first admin; changing it
later has no effect. To set a new password (it also unlocks the account and signs it out):

```bash
docker compose exec vulcanucf vulcanucf reset-password                # asks for the new password
docker compose exec vulcanucf vulcanucf reset-password --from-env     # takes ADMIN_PASSWORD from .env
docker compose exec vulcanucf vulcanucf reset-password alice --disable-totp   # lost authenticator too
docker compose exec vulcanucf vulcanucf reset-password alice --enable         # also re-enable a disabled account
```

A disabled account stays disabled unless you pass `--enable`.

## Integrations

### SIEM integration

There is no live SIEM connector; instead the SIEM side pushes data to the app (see
[deploy/siem/](deploy/siem/) for a small client and Splunk / Sentinel searches):

- **API tokens** (*Settings → Integrations*, admin): each token is its own service account with the analyst
  or auditor role, sent as `Authorization: Bearer mgm_…`. Its access limits what it may call:
  *SIEM push only* (the default) reaches only the SIEM endpoints below, *Read only* any `GET`,
  or both. So a leaked SIEM token cannot change the catalogue. Revoking it disables the account;
  what it did stays in the audit log.
- **Rule inventory** `PUT /api/integrations/siem/<source>/rules`: the SIEM's full rule list. The
  *Settings → Integrations* shows SIEM rules without a use case (with suggestions by ATT&CK technique),
  rules disabled in the SIEM but operational in the app, and linked ids no SIEM reports.
- **Alert counts** `POST /api/integrations/siem/<source>/alerts`: alerts, incidents and false
  positives per SIEM rule and month become the output metrics of the linked L3 rules
  (`mode: replace` for month totals, `add` for daily pushes, `?dry_run=true` to check). Send a
  `batch_id` with `add` pushes: a retry with the same id is not counted twice.

A SIEM rule is linked through the field *SIEM rule IDs* on the rule page, or by using the L3 code
as the SIEM rule id.

### Git repository (optional)

Set `GIT_REMOTE_URL` plus `GIT_TOKEN` (HTTPS) or `GIT_SSH_KEY_FILE` (SSH) and the app pushes every
configuration commit to that repository as a real git commit with the same author, date and
message, on `usecases/<L1>/<L2>/<L3>.json` (a `.yaml` file written by older versions is replaced
by the `.json` file at the rule's next export). Tags become `<code>/<tag>`, e.g.
`AO-CRE-01/verified-2026-11-13`. Configuration files of log sources go to
`logsources/<log source>/<file name>`; when a file is renamed, archived or restored in the app, a
commit with the trailer `Vulcan-Layout: true` moves or removes it. Sync runs in the background after each commit
(`GIT_AUTO_SYNC`) and at startup; admins see the state and can sync by hand under
*Settings → Import / Export*. To try it locally: `docker compose --profile gitea up -d` starts Gitea on port
3000 with user vulcan / vulcan-password and an empty repository `vulcan/usecases`; use the Gitea
values from `.env.example`.

**Two-way sync** (`GIT_PULL=true`, off by default): commits that people push to the branch and
that change one of these files are read back into the app as new config commits, with the git
author, date and message and a *from git* badge in the history. The app checks the repository
every `GIT_PULL_INTERVAL_MINUTES` (5) and at every sync; set `GIT_WEBHOOK_SECRET` and add a push
webhook to `<BASE_URL>/api/git/webhook` to pick changes up at once (GitHub and Gitea/Forgejo
signatures, GitLab token header, or `X-Vulcan-Token: <secret>`; the older `X-Magma-Token` still
works). Rules:

- Only valid JSON in a `.json` file of an existing rule is taken over; deleting the file clears
  the config. For a log source file the content must match its format (JSON, YAML, XML; plain
  text is always taken over), and only files that exist in the app are read back.
- If the same config was also changed in the app and that change is not in git yet, the app
  version wins and is pushed on top. The git change stays in the repository history.
- What was not taken over (conflict, invalid content, unknown path) is listed under
  *Settings → Import / Export → Git repository* and in the audit log as `config_import`.
- The local working copy is a cache: it is reset to the remote branch before every sync, so
  force-pushes or edits in the repository never block the sync.

## Languages

The interface is available in English, German and Dutch. Pick the language at the bottom of the
sidebar (or on the sign-in page); it is saved on your account and follows you to other browsers.
Without a choice the browser language is used. The data itself (use case names, descriptions, the
ATT&CK catalogue) stays as entered; the Excel export keeps the classic English sheet layout.

Texts live in `frontend/src/locales/{de,nl}.json`, keyed by the English text used in
`t("...")`. `npm run i18n:check` (also in CI) fails when a text has no German or Dutch entry or a
`{placeholder}` got lost. Labels sent by the API (definition of done, change drivers, trend
metrics) are listed in `frontend/src/serverTexts.ts` so they are translated too.

## Operations

### PostgreSQL

SQLite (one file in the volume) is fine for a small team. For more users or several app
replicas, use PostgreSQL:

```bash
echo "POSTGRES_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')" >> .env
docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d --build
```

Or point `DATABASE_URL` at your own server (`postgresql+psycopg://user:pw@host:5432/db`;
`postgres://` URLs work too). What the app does on PostgreSQL:

- Waits up to `DB_WAIT_SECONDS` (60) for the database on startup, then migrates.
- Several replicas can share one database: migrations and seeding run under an advisory lock,
  and the scheduled snapshot and the git sync run on one replica at a time.
- Connection pool with health checks (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_POOL_RECYCLE`), all
  sessions in UTC, optional `DB_STATEMENT_TIMEOUT_MS`.
- Two saves of the same rule config at the same moment cannot get the same revision; the loser
  gets a 409 and reloads.

**Moving from SQLite to PostgreSQL.** Start the Postgres stack once so the database exists, stop
the app (`docker compose … stop vulcanucf`), then copy everything (users, history, configs,
snapshots …) from the old volume:

```bash
docker compose -f docker-compose.yml -f docker-compose.postgres.yml run --rm vulcanucf \
  vulcanucf db-copy --source sqlite:////data/magma.db \
  --target "postgresql+psycopg://magma:$POSTGRES_PASSWORD@postgres:5432/magma" --replace
```

`--replace` is needed because the first start already seeded the catalogue and the first admin.
Ids are kept and the sequences are moved past them. An empty or mistyped source is refused, so
`--replace` cannot wipe the target by accident.

### Command line

The container has a `vulcanucf` command (`docker compose exec vulcanucf vulcanucf <command>`). The
old name `magma` still works.

| Command | Does |
|---|---|
| `vulcanucf migrate` | apply database migrations and seed an empty database (also runs on every start) |
| `vulcanucf demo-data --seed 42` | replace the data with generated demo data |
| `vulcanucf db-copy --target <url> [--source <url>] [--replace]` | copy all data to another database |
| `vulcanucf reset-password [user] [--from-env] [--disable-totp] [--enable]` | set a new password for a local account and unlock it |
| `vulcanucf rotate-secret --old <key>` | re-encrypt stored TOTP secrets with the current `SECRET_KEY` |

### Demo data

Generated, reproducible sample data (random but fixed per seed, with made-up names) fills metrics,
checks, drivers, twelve monthly snapshots, a matching change log and output metrics. Start with
`DEMO_DATA=true`, or run `vulcanucf demo-data --seed 42` (or `python -m app.demo --seed 42` in
`backend/`). With `ALLOW_DEMO_DATA=true` (or `DEMO_DATA=true`) admins can also load it under
*Settings → Import / Export*. Loading deletes the check, lifecycle and configuration history, so
leave both off in production.

### ATT&CK data

The app ships a compact copy of MITRE ATT&CK Enterprise (`backend/app/attack_data/enterprise.json`),
so the coverage page works offline. Admins can switch to online updates or import a newer
`enterprise-attack.json` under *Settings → MITRE ATT&CK data*. To refresh the bundled copy in the
code instead:

```bash
cd backend && python -m app.attack_data.update            # downloads the latest enterprise-attack.json
python -m app.attack_data.update path/to/enterprise-attack.json
```

### Versions and updates

The bottom of the menu shows the running version to everyone signed in, for example `v1.2.0`
for a release or `v1.2.0-3-ge0e6d16` for a build 3 commits after v1.2.0 (a *development
build*). Click it for the commit, the build time and a link to the commit on GitHub. Anonymous
callers of `/api/version` get only the app name, so the version is not advertised.

Once a day the server asks the GitHub Releases API for the newest release of
`UPDATE_CHECK_REPO`. When it is newer than the running version, admins see a banner with the
release notes and the update steps; each admin can dismiss it for that version. If a newer
release has `[security]` in its notes, the banner is red and cannot be dismissed. Drafts and
pre-releases (`v1.3.0-rc1`) are ignored, and development builds are not told to update to the
release they are based on. Nothing about the installation is sent. Set `UPDATE_CHECK=false` when
the server has no internet access; when the check fails, admins see that it could not check.

Where the version comes from:

- **Release images** (`ghcr.io/s0mberlain/vulcanucf`): CI writes the version, commit and build time
  into the image.
- **Built from a checkout**: `scripts/build.sh` (= `docker compose build`) or
  `scripts/build.sh up -d` passes `git describe` to the build. A plain `docker compose build`
  works too, and the app then shows the version as unknown.
- **Run from source** (development): the app asks `git describe` itself.

**Making a release.** Tag main with a lowercase version and push the tag:
`git tag v1.2.1 && git push origin v1.2.1`. CI builds and pushes the image (`1.2.1` and `latest`)
and creates the GitHub Release with notes generated from the merged pull requests. For a release
that fixes a security problem, edit the release and add `[security]` to its notes. Tags up to
V1.1.2 were written with a capital V; CI and the version check accept both.

**Updating an installation:**

```bash
docker compose pull && docker compose up -d        # release image
git pull && scripts/build.sh up -d                  # built from a checkout
```

The database is migrated on start. Read the release notes and the upgrade notes below first.

### Upgrade notes

- **Security fixes (migration 0034).** Names of deleted accounts are kept in a new table
  `retired_usernames` and cannot be used for new accounts; the migration fills it with the
  authors of tests, files, rounds and tasks that have no account any more. An SSO sign-in
  whose user name is retired is refused with "name taken". Git sync with `GIT_TOKEN` needs git
  2.31 or newer (the image has it).
- **Rename to Vulcan UCF (December 2026).** The app was called MaGMa UCF / MagmaGUI before. What changes
  for an existing installation:
  - **Image**: release images are now published as `ghcr.io/s0mberlain/vulcanucf`. The old
    `ghcr.io/s0mberlain/magmagui` gets no more updates. If you use your own compose file, change
    its `image:` line.
  - **Compose service**: the service and container in `docker-compose.yml` are now called
    `vulcanucf` (was `magma`). Take the new compose file and start it with
    `docker compose pull && docker compose up -d --remove-orphans`; without `--remove-orphans`
    the old `magma` container keeps running and holds port 8080. Commands are now
    `docker compose exec vulcanucf vulcanucf …`.
  - **Kept so nothing breaks**: the data volumes `magma-data` and `magma-pg`, the SQLite file
    `/data/magma.db`, the bundled PostgreSQL database and user `magma`, the session cookie (nobody
    is signed out), the `Magma-Commit` trailer in the git repository and the key derivation for
    stored TOTP and SSO secrets. The `magma` command, `MAGMA_PORT`, the `X-Magma-Token` webhook
    header and `deploy/siem/magma_push.py` with `MAGMA_URL`/`MAGMA_TOKEN` still work next to the
    new names.
  - **Changed defaults**: new git commits of the app are made as *Vulcan UCF* with the address
    `vulcan@<GIT_AUTHOR_EMAIL_DOMAIN>`, which now defaults to `vulcan.local` (set
    `GIT_AUTHOR_EMAIL_DOMAIN=magma.local` to keep the old addresses). Downloads are named
    `vulcan-ucf-…`, and the JSON export says `"format": "vulcan-ucf-export"`.
- **Menu (December 2026).** The menu was regrouped into Plan, Build, Verify and Measure, with one
  Settings page. Old addresses such as `/drivers`, `/verification` or `/admin/users` redirect to
  the new place, so bookmarks keep working.
- **Rule configurations (migration 0014).** Configurations used to be YAML. On upgrade, the latest
  YAML version of each rule gets a JSON commit with the same data on top (author `system`; YAML
  comments are dropped). The YAML versions stay in the history. Old L2 configurations stay in the
  database and the JSON export but are no longer shown.
- App settings changed in the UI (SIEM name format, ATT&CK source, log source interval, SSO) are
  stored in the database table `app_settings`, so they are part of a database backup.

### Backup

Back up the database: the SQLite file in the `magma-data` volume (`/data/magma.db`), or your
PostgreSQL database with the usual tools. `vulcanucf db-copy` also copies everything into another
database. Interview evidence is stored in the database, so it is only in a database backup, not in
the JSON export.

### Reverse proxy and health checks

Behind a reverse proxy, set `FORWARDED_ALLOW_IPS` to the proxy's address so the audit log records
the real client address (the image trusts only `127.0.0.1` by default; never use `*` when the
port is reachable directly). Without it every user appears to come from the proxy's address, so
the per-address sign-in limit counts all users together; the app logs a warning once when it sees
this. Set `BASE_URL` to the public `https://` URL.

`GET /api/ready` checks the database (503 when it is down), `GET /api/health` only the process.

## Security notes

- `SECRET_KEY` is required (at least 32 characters); `ALLOW_WEAK_SECRET_KEY=true` is for local
  development only.
- Changing a password, turning on two-factor login, or an admin resetting either signs the
  account out everywhere else.
- Wrong passwords and codes count toward the account lockout (`MAX_FAILED_LOGINS`,
  `LOCKOUT_MINUTES`), also on the *Account* page. Failed sign-ins per client address are limited
  too (`LOGIN_IP_MAX_FAILURES` per `LOGIN_IP_WINDOW_MINUTES`, in memory per process).
- Every response carries a strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`
  and, with an `https://` `BASE_URL`, HSTS. The audit log records the client address.
- **Two-way git sync is a trust boundary**: anyone who can push to the branch can change configs
  in the app. Protect the branch like you would the analyst role. Imported commits are shown with
  a `git:` prefix before the git author name (it is self-asserted), and a `Magma-Commit` trailer
  in someone else's commit is only trusted when the content matches the app's commit.
- SSO sessions last `SSO_SESSION_HOURS` (8) instead of `SESSION_HOURS`, and the role of an SSO
  account is set by the identity provider only.
- Red team accounts may only call the sign-in and purple team endpoints they need; every other
  endpoint answers 403, so new endpoints are closed to them by default.
- Requests larger than `MAX_BODY_MB` (25) are refused with 413, and text fields have length
  limits.
- Changes made with the session cookie (POST, PUT, PATCH, DELETE) are refused with 403 when the
  browser sends an `Origin` or `Referer` of another site; API tokens are not affected.
- Viewing and downloading interview evidence and exporting an interview PDF are written to the
  audit log (once per user, file and hour). All evidence together is limited by
  `EVIDENCE_MAX_TOTAL_MB` (2048).
- The API docs load their assets from the app itself, not from a CDN.
- The SSO login page shows fixed texts only; IdP error details go to the log.
- The name of a deleted account is never given to a new account (local, SSO or API token).
  Tests, files, rounds and tasks record their author by user name, so a new account with that
  name would otherwise be able to change or remove them.
- The DeTT&CT import refuses YAML aliases and files with more than 20,000 entries.
- The git token (`GIT_TOKEN`) reaches git through the environment of each call, never through
  the command line or `.git/config`.
- Python dependencies are installed from `backend/requirements.lock` with hash checks, and the
  base images and GitHub Actions are pinned to digests and commit SHAs; Dependabot proposes
  updates.

## Development

Backend (Python 3.12+, FastAPI, SQLAlchemy, Alembic):

```bash
cd backend
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.lock && pip install --no-deps -e .
uvicorn app.main:app --reload --port 8000
```

Frontend (Node 22, React + Vite + TypeScript), proxies `/api` to port 8000:

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173
npm run build      # type check and production build into dist/
```

For local development without a strong key, start the backend with
`ALLOW_WEAK_SECRET_KEY=true` or set a `SECRET_KEY`; add `DEMO_DATA=true` for sample content.

### Tests and checks

```bash
cd backend
pytest -n auto && ruff check . && ruff format --check .   # -n auto: on every core (pytest-xdist)
pytest -n auto --cov && coverage report                     # with line coverage
# the same tests on PostgreSQL; the user needs CREATEDB (each test gets a fresh database,
# cloned from a migrated template):
TEST_DATABASE_URL=postgresql+psycopg://user:pw@localhost/vulcan_test pytest -n auto

cd frontend
npm run typecheck
npm run lint        # oxlint
npm test            # unit tests, type-checked first
npm run i18n:check
# against a running throwaway server (they change its data):
VULCAN_PASSWORD=… node scripts/smoke.mjs --prepare   # every page renders without errors
VULCAN_PASSWORD=… node scripts/flows.mjs             # a few things users do, end to end
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs on every pull request, on main,
on version tags and weekly:

- **audit**: `pip-audit` and `npm audit`; an advisory ignored for lack of a fix fails the run
  once a fix is out
- **backend**: lock files up to date, ruff, the test suite on SQLite with a coverage report in
  the run summary; **backend-py312** the suite on the oldest supported Python;
  **backend-postgres** the suite on PostgreSQL 16 (including a check that the migrations match
  the models)
- **frontend**: oxlint, i18n check, unit tests, type check and build
- **image**: builds the Docker image once and tests it: curl smoke test, every page in a
  browser, the interaction flows, and an upgrade from the previous release's image with its
  demo data
- **publish** and **release** (version tags `v*` only): push that image to GHCR once every job
  passed, and create the GitHub release

[CodeQL](.github/workflows/codeql.yml) scans the Python, TypeScript and workflow code.

Database changes need an Alembic migration in `backend/app/migrations/`.

Python dependencies are locked with hashes in `backend/requirements.lock` (what the image
installs) and `backend/requirements-dev.lock` (with the test tools). After a change to
`pyproject.toml`, regenerate both with the command in their second line (needs
[uv](https://docs.astral.sh/uv/)); CI fails while they are out of date.

### Screenshots of the user guide

`frontend/scripts/guide-screenshots.mjs` retakes every image in `docs/screenshots` from a running
app, so the guide (also shown in the app's help) matches the screens after a UI change. Start a
throwaway instance with `ALLOW_DEMO_DATA=true` (backend and `npm run dev`), then:

```bash
cd frontend
npx playwright install chromium        # once, or set CHROMIUM to a browser binary
VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs --prepare   # all shots
VULCAN_PASSWORD=… node scripts/guide-screenshots.mjs home due-checks   # only these
```

`--prepare` loads the demo data (which replaces all data) and adds the systems, interviews,
campaigns, tests, tasks and log source details the shots show. It refuses to run when the server
does not allow demo data. `VULCAN_URL` (default `http://localhost:5173`) and `VULCAN_USER`
(default `admin`) point it elsewhere.

### Smoke test in the browser

`frontend/scripts/smoke.mjs` opens every page (each route of `src/App.tsx`, the detail pages
with the same demo scene) and fails when one does not render or shows an uncaught error, a console
error, a Content Security Policy violation or a server error. CI runs it against the built image;
locally, against the app on port 8080 (the image, or the backend serving `frontend/dist`):

```bash
cd frontend
VULCAN_URL=http://localhost:8080 VULCAN_PASSWORD=… node scripts/smoke.mjs --prepare
```

A new route in `App.tsx` makes it fail until the route is added to its `PAGES` list.

## API

The frontend uses a JSON API under `/api`, which can also be used directly:

- Interactive API docs at `/api/docs` and the OpenAPI schema at `/api/openapi.json`, for signed-in
  users.
- Authentication: the session cookie of a signed-in user, or an API token from *Settings → Integrations* as
  `Authorization: Bearer mgm_…` (see [SIEM integration](#siem-integration) for what a token may
  call).
- Imports have a dry run (`?dry_run=true` or a *Check* step) that shows the result without
  saving.
- Concurrent edits are detected with a version number: a stale save gets 409 and the client
  reloads.
- `GET /api/health` (process), `GET /api/ready` (database) and `GET /api/version` (app name)
  need no sign-in. `GET /api/system/version` returns the running version to signed-in users.
- Git push webhook: `POST /api/git/webhook` (see [Git repository](#git-repository-optional)).

## Project layout

```
backend/      FastAPI app (API under /api, serves the built SPA), migrations, tests
frontend/     React single-page app, locales in src/locales/
deploy/       Keycloak realm and Gitea init for local testing, SIEM push client and searches
docs/         user guide and screenshots (also built into the Help page), original plan M0 to M7 (historical)
features/     feature specifications (PROJ-1 to PROJ-4)
Dockerfile    multi-stage build: frontend → Python runtime, one container on port 8080
```

[docs/PLAN.md](docs/PLAN.md) is the original plan (historical); later features are specified in
[features/](features/INDEX.md).
