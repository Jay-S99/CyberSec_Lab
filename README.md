# DoomVault

DoomVault is a cybersecurity-focused academic web application that models a
fictional classified intelligence archive. It demonstrates secure application
design through authentication, server-side authorization, account
administration, classified dossier handling, incident reporting, controlled
approval workflows, bot protection, and security-event monitoring.

The interface uses an original Marvel-inspired visual theme for an unofficial
educational fan project. DoomVault is not affiliated with Marvel or Disney.

**Documentation:** [Architecture](docs/architecture.md) |
[Security monitoring and verification](docs/module3_report.md) |
[Polish monitoring documentation](docs/module3_report_pl.md) |
[Documentation index](#documentation)

## Screenshots

### Secure Authentication Terminal

![DoomVault secure authentication terminal](docs/screenshots/login.png)

### Intelligence Command Center

![DoomVault administrator command center](docs/screenshots/command-center.png)

### Authorized Workspaces & Access Profile

![DoomVault authorized workspaces and administrator access profile](docs/screenshots/authorized-workspaces.png)

## Key features

- English and Polish interfaces with a CSRF-protected language switcher
- Five least-privilege roles: administrator, manager, editor, employee, and reader
- Administrator account lifecycle management and security-policy controls
- Classified dossier registry with ownership and clearance checks
- Private incident reporting and incident-to-dossier conversion
- Review, approval, rejection, and explicit declassification workflows
- Additional access and workflow restrictions for `DOOM_LEVEL` dossiers
- Administrator Security Logs with combined filters, pagination, and CSV export
- SHA-512 audit-chain verification and persistent in-application security alerts
- Responsive command-center interface built with HTML, CSS, and vanilla JavaScript

## Implemented modules

| Module | Implemented scope | Documentation |
| --- | --- | --- |
| 1. Identity and access | Password policy, temporary credentials, server-side sessions, five-role RBAC, account administration, and dossier/incident workflows | [Project report](docs/project_report.md), [RBAC matrix](docs/rbac.md) |
| 2. Bot protection and deception | Server-side Cloudflare Turnstile, login honeypot, account/IP throttling, non-authenticating canary identities, and DNS-decoy support | [Authentication](docs/authentication.md), [Modules 1-3 conclusions](docs/module3_report.md#11-final-conclusions---modules-1-3) |
| 3. Security monitoring | SQLite event journal, SHA-512 chain, integrity verification, log explorer, CSV export, two detection rules, and administrator notifications | [Implementation and verification (EN)](docs/module3_report.md), [Polish version](docs/module3_report_pl.md) |

The monitoring documentation includes 22 captured figures covering integrity
checks, isolated-database tampering demonstrations, filtering, CSV export,
alerts, read acknowledgement, access denial, and SQLite hash storage. The
captures record specific verification sessions; they do not prove every
supported edge case or replace automated regression tests.

## Technology stack

- Python 3.11+
- Flask and Jinja2
- SQLite through Python's built-in `sqlite3` module
- HTML, CSS, and vanilla JavaScript
- `argon2-cffi` for Argon2id password hashing
- pytest

## Security features

- Argon2id password hashing; plaintext passwords are never stored
- Configurable minimum password length, forbidden-word policy, password history,
  and password expiration
- One-time temporary credentials with a maximum 12-hour lifetime and mandatory
  first-login password change
- Server-side sessions using random identifiers whose SHA-256 hashes are stored
  in SQLite
- Session inactivity expiration, revocation, role-change invalidation, and
  rotation after a password change
- Host-only, HttpOnly, SameSite cookies, with Secure cookies required in the
  production configuration
- Backend RBAC, live account-state checks, resource ownership validation, and
  separate `DOOM_LEVEL` permission enforcement
- CSRF protection for authentication, account, policy, localization, and
  workflow mutations
- Server-side Cloudflare Turnstile verification on login and password changes,
  with production checks for configured keys and allowed hostnames
- A hidden login honeypot and separate account/IP failure tracking; default
  thresholds are five account failures and twenty IP failures, with a
  15-minute window and cooldown
- Canary identities that cannot authenticate, an optional validated outbound
  Canarytokens request, and DNS-decoy configuration without automatic triggering
- Parameterized SQL, bounded request fields, Jinja autoescaping, and generic
  authorization/error responses
- Validated, size-bounded JSON dossier files stored outside public static paths,
  with traversal and symbolic-link protection
- Atomic dossier writes and conditional workflow transitions
- Content Security Policy, clickjacking protection, `nosniff`, strict referrer
  policy, no-store caching, and production-only HSTS
- Sanitized security events that omit passwords, session identifiers, CSRF
  tokens, and dossier content
- A SQLite audit journal with actor/target context, UTC timestamps, outcomes,
  bounded text, and a canonical JSON SHA-512 chain
- Administrator-only journal filtering by related user, UTC date, and event
  type, with pagination and audited CSV generation
- CSV formula-prefix neutralization and a 10,000-record export limit
- A HIGH `failed_login_burst` alert for at least five failed password attempts
  against one account within five minutes
- A CRITICAL `mass_account_disabling` alert when one administrator blocks or
  deletes at least three distinct accounts within ten minutes
- Persistent alerts with evidence event IDs, duplicate suppression, unread
  counters, and CSRF-protected mark-as-read actions

The audit chain detects content changes and broken predecessor links. It is
unkeyed: an attacker with database rewrite access can recompute it, and deleting
only a trailing suffix is not detected without a trusted external checkpoint.
Alert records and read status are stored separately from the protected journal.
See the [integrity limitations](docs/module3_report.md#43-limits-of-the-mechanism)
and [verification results](docs/module3_report.md#8-manual-verification-and-results).

Variant 10 alerts are delivered inside the application. External Canarytokens
requests are optional; their presence in the code does not confirm deployment
configuration or notification delivery. No external SIEM integration is claimed.

## Application roles

- **Administrator** — manages users and application security policies; receives
  no implicit dossier clearance.
- **Manager** — reviews classified dossiers and may declassify eligible approved
  records.
- **Editor** — reviews submitted incidents and creates, edits, and submits owned
  dossier drafts.
- **Employee** — creates incident reports and reads only their own reports.
- **Reader** — reads successfully declassified dossiers only.

All permissions are enforced on the server. Navigation visibility is only a
presentation aid and never grants access.

## Getting started

### Windows (Git Bash)

```bash
python -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
flask --app app init-db
flask --app app seed-db
```

### Linux and macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
flask --app app init-db
flask --app app seed-db
```

The seed command creates inactive identities without usable credentials. A local
operator can issue a one-time credential for an existing identity with:

```bash
flask --app app provision-user ADMIN
```

The credential is displayed once in the local terminal and must not be stored in
source control or documentation.

## Running the application

From the activated environment, run either:

```bash
python app.py
```

or:

```bash
flask --app app run
```

The development server listens on `http://127.0.0.1:5000`. Debug mode is
disabled by default. The health endpoint is available at `/health`.

The SQLite database defaults to `instance/doomvault.db`. Set
`DOOMVAULT_DATABASE` to use another path and `DOOMVAULT_DOSSIER_DIRECTORY` to
use another dossier directory. Runtime database files are ignored by Git.

Development uses Cloudflare's official Turnstile test keys by default. These
keys support local testing and are rejected by the production configuration.
Login and password changes still require server-side Turnstile verification;
the test keys do not provide an offline authentication bypass.

For HTTPS production operation, configure `DOOMVAULT_ENV=production`,
`TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY`, and
`TURNSTILE_ALLOWED_HOSTNAMES` before starting the process. Allowed hostnames
are comma-separated. Production startup rejects missing configuration and
known test keys. Production mode also enables Secure authentication and CSRF
cookies and HSTS. The application does not provide deployment infrastructure
or TLS termination.

When upgrading an existing database, back it up and apply the supported schema
updates with `flask --app app init-db`. A wholly uninitialized legacy audit
history additionally requires `flask --app app init-audit-chain` before new
events can be recorded. Initialization establishes a baseline; it does not
prove the authenticity of older records or repair a damaged chain. See the
[audit-chain documentation](docs/module3_report.md#4-sha-512-audit-journal-integrity).

## Testing

Run the complete local suite from the repository root:

```bash
python -m pytest -q
```

Tests use isolated temporary databases and dossier directories. They cover
authentication, password policy, session expiration and revocation, RBAC,
ownership, classified and `DOOM_LEVEL` access, CSRF, input validation, SQL
search behavior, output escaping, storage boundaries, workflow transitions,
account administration, security settings, and localization redirects.

The latest recorded local run (5 December 2026) completed with **545 passed,
56 failed, and 1 skipped**. Several failures stem from older authentication
helpers that omit Turnstile tokens; other failing expectations concern CSP,
production configuration, authorization responses, and the expanded audit
schema. The complete suite is not currently passing. Dedicated regression
coverage for the newer bot-protection, audit-chain, and alert mechanisms remains
to be added. Historical passing totals in earlier reports describe their
original development stages, not the current checkout.

## Project structure

```text
app.py                  Flask application factory
config.py               Security and runtime configuration
database.py             SQLite connection and schema initialization
schema.sql              Database tables, constraints, indexes, and triggers
auth/                   Authentication, passwords, and server-side sessions
security/               Authorization, CSRF, Turnstile, canaries, audit, alerts
modules/                Administration, dossier, incident, and workflow logic
templates/              Jinja2 application views
static/                 Shared CSS and JavaScript
locales/                English and Polish translation catalogs
data/dossiers/          Non-public fictional dossier JSON documents
docs/                   Design, security, and module documentation
tests/                  pytest regression suite
scripts/bot_simulation.py Bounded local bot-defense simulation utility
instance/               Ignored local runtime data
```

## Documentation

| Topic | Documents |
| --- | --- |
| Architecture and storage | [Architecture](docs/architecture.md), [Database](docs/database.md) |
| Authentication and sessions | [Authentication](docs/authentication.md), [Session management](docs/session_management.md) |
| Access control | [Authorization](docs/authorization.md), [Roles and permissions](docs/rbac.md) |
| Administration | [User management](docs/user_management.md), [Security policies](docs/security_policies.md) |
| Dossiers and incidents | [Dossier management](docs/dossier_management.md), [Classification and approval workflow](docs/dossier_workflow.md) |
| Monitoring, integrity, export, and alerts | [Module 3 technical documentation (EN)](docs/module3_report.md), [Dokumentacja Modułu 3 (PL)](docs/module3_report_pl.md) |
| Earlier project report | [Markdown](docs/project_report.md), [PDF](docs/DoomVault_Project_Report.pdf) |
| Historical implementation and review records | [RBAC implementation](docs/task2.2-report.md), [User-management implementation](docs/task3.1-report.md), [Task6.1 security review](docs/security_review.md) |

Earlier reports and task-specific notes preserve the scope and test results of
their development stage. For the later bot-protection and monitoring features,
use the Module 3 documentation. Consult [Testing](#testing) for the latest
recorded regression status.

## Disclaimer

DoomVault is an unofficial educational fan project. It is not affiliated with,
endorsed by, or associated with Marvel or Disney. Organization names inspired
by the Marvel Cinematic Universe are used only as fictional theme material for
coursework and a cybersecurity portfolio.
