# DoomVault

## Security Event Monitoring and Logging - Implementation and Verification

**Module 3 - Technical Documentation**  
**Individual Variant: 10**  
**Report prepared:** 4 December 2026  
**Source repository:** https://github.com/Jay-S99/CyberSec_Lab

This document describes the Flask security-monitoring implementation and its recorded manual verification, supported by 22 figures. The evidence reflects the captured verification sessions rather than a new test execution. For the Polish version, see [module3_report_pl.md](module3_report_pl.md). DoomVault is an unofficial educational fan project, unaffiliated with Marvel or Disney.

## 1. Introduction

Security monitoring connects individual application actions into an accountable history. An audit event records who acted, what happened, when it happened, and whether the operation succeeded. Context is essential: a failed authentication and an administrator blocking an account require different interpretations even when both prevent access.

UTC timestamps allow events to be compared without local daylight-saving ambiguity. They do not establish that the host clock is correct. Records should contain enough context for investigation while excluding credentials and session secrets. Retention and access controls matter because a useful investigation history also concentrates information about users and system behavior. OWASP provides application logging guidance [1]; NIST describes enterprise log-management processes [2].

Log injection occurs when untrusted input is interpreted as log structure, allowing misleading entries or fields. Structured storage, validated event identifiers, and controlled rendering reduce ambiguity. A SIEM (Security Information and Event Management) platform collects events from multiple systems and correlates them for investigation. DoomVault implements a small local teaching example with two fixed rules, rather than a complete SIEM. Security logging also belongs within the broader application-risk perspective of the OWASP Top 10 [3].

## 2. Project objectives and Variant 10

DoomVault continues the authentication and authorization work of Module 1 and the bot-protection and deception controls of Module 2. Module 3 adds a persistent security journal, integrity verification, an administrator log explorer, CSV export, event correlation, and in-application notifications.

| Requirement | Implemented realization |
| --- | --- |
| Individual variant | 10 |
| Journal storage | SQLite `security_events` table |
| Integrity algorithm | SHA-512 over canonical event JSON and the preceding hash |
| Hash storage | `previous_hash` and `entry_hash` columns |
| Common detection rule | At least five failed password attempts against one account in five minutes |
| Variant detection rule | One administrator blocks or deletes at least three distinct accounts in ten minutes |
| Notification channel | Persistent administrator-only Security Alerts interface |

SQLite fits this local laboratory because it provides SQL queries and transactions without a separate database server [5]. Its suitability here does not establish suitability for a high-volume centralized monitoring service. The application stores alerts separately from the journal, while recording alert creation in the protected journal.

## 3. Security event logging

### 3.1 Actual journal fields

`schema.sql` defines the following fields. Actor and target identities are separate: an administrator may act on another account, and an unauthenticated attempt may target a known account.

| Field | Meaning |
| --- | --- |
| `id` | Integer primary key; determines chain traversal order |
| `user_id` | Acting user, when attributable to an authenticated identity |
| `actor_type` | USER, UNAUTHENTICATED, SYSTEM; schema also permits legacy UNKNOWN |
| `target_user_id` | Affected account, when known |
| `ip_address` | Source address, normally from Flask `request.remote_addr` |
| `event_type` | Validated machine-readable action identifier |
| `description` | Bounded contextual explanation |
| `outcome` | SUCCESS or FAILURE; schema permits legacy NULL |
| `created_at` | UTC text timestamp |
| `previous_hash` | Previous entry digest, or genesis value |
| `entry_hash` | Digest of this event and its preceding digest |

`record_security_event()` in `security/security_log.py` centralizes writes. It validates event types against `[a-z][a-z0-9_]{0,63}`, validates actor/outcome combinations, and bounds descriptions to 512 characters and addresses to 64 characters. Nonprintable characters, including line breaks, become question marks. This reduces log-injection opportunities; it does not make arbitrary sensitive text safe to log.

The logger starts `BEGIN IMMEDIATE` when it owns the transaction, inserts the event, computes its digest from the stored row, and saves the two hashes. Relevant events are then passed to detection inside the same transaction. An exception rolls back an owned transaction. When called inside another transaction, the caller controls commit and rollback.

### 3.2 Recorded event families

| Area | Actual identifiers from the inspected implementation |
| --- | --- |
| Authentication | `login_success`, `login_failure` |
| Sessions and logout | `session_created`, `session_expired`, `session_revoked`, `session_logout` |
| Login protection | `account_temporarily_locked`, `account_lockout_expired`, `ip_rate_limit_triggered`, `login_honeypot_triggered` |
| Password changes | `password_change_success`, `password_change_failed`, `user_password_reset` / `password_reset` helper support |
| User administration | `user_created`, `user_updated`, `user_role_changed`, `user_blocked`, `user_unblocked`, `user_deleted` |
| Security configuration | `security_setting_changed`, `password_policy_enabled`, `password_policy_disabled`, `password_validity_changed`, `session_timeout_changed`, `forbidden_word_added`, `forbidden_word_updated`, `forbidden_word_deleted` |
| Access and workflow | `authorization_denied`, `workflow_transition_denied` |
| Deception and bot protection | `canary_account_triggered`, Turnstile verification failures/unavailability, canary dispatch lifecycle events |
| Audit operations | `audit_integrity_verified`, `audit_log_exported`, `security_alert_triggered` |

Additional dossier and incident lifecycle events are supported by the same logger. This table describes source-supported event families, not a claim that every type appears in the supplied screenshots. The password-change path records an outcome and context, never the entered password.

### 3.3 Genuine sanitized event example

The following is transcribed from the journal interface in Figures 3 and 4, not fabricated as a database row:

```text
Event ID: 156
Timestamp UTC: 2026-12-04T21:19:24Z
Actor: ADMIN
Affected user: none displayed
Source IP: 127.0.0.1
Event type: audit_integrity_verified
Description: Audit integrity verified; checked_entries=155.
Outcome: SUCCESS
```

The loopback address and laboratory account name are retained as useful non-secret evidence. This excerpt does not expose a credential. The interface does not show hash columns; the supplementary SQLite query in Figure 22 shows those columns directly.

## 4. SHA-512 audit journal integrity

### 4.1 Canonical representation and chaining

SHA-512 produces a 512-bit digest represented here as 128 lowercase hexadecimal characters. Python provides the implementation through `hashlib.sha512()` [4]. The protected fields are exactly `id`, `user_id`, `actor_type`, `target_user_id`, `ip_address`, `event_type`, `description`, `outcome`, and `created_at`, together with `previous_hash`.

The following complete function is an authentic short excerpt from `security/audit_integrity.py`:

```python
def calculate_entry_hash(event, previous_hash):
    payload = {field: event[field] for field in AUDIT_FIELDS}
    payload["previous_hash"] = previous_hash
    canonical_event = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha512(canonical_event.encode("utf-8")).hexdigest()
```

Sorted keys, compact separators, UTF-8 encoding, and preservation of non-ASCII characters define a repeatable serialization. Values retain their JSON types; a null identity differs from a textual value. The digest column itself is excluded to avoid circular input. The first entry uses `GENESIS_HASH = "0" * 128`; every later entry uses the preceding stored `entry_hash`. Figure 22 shows a genuine SQLite query returning IDs 150-141 in descending order, with populated `previous_hash` and `entry_hash` columns. The visible prefix of row 150's preceding hash matches row 149's entry hash. Truncated cells do not permit full digest comparison from this screenshot alone. Older rows visibly retain legacy UNKNOWN actors and NULL outcomes; they are not rewritten or presented as new-format events.

The existing initialization utility hashes wholly uninitialized legacy histories in ascending ID order. A partially initialized history is rejected. This is a migration operation, not evidence that pre-migration records were authentic. No initialization or journal modification was performed while preparing this report.

### 4.2 Verification and observed evidence

`verify_audit_chain()` reads entries in ascending ID order. It checks initialization state, the hexadecimal hash format, the previous-link equality, and a freshly calculated content digest. Results include status, number of successfully checked entries, first affected event ID, reason, and UTC verification time. Statuses are INTACT, TAMPERED, or UNVERIFIABLE.

Figure 2 shows an intact journal with 152 checked entries. Figures 7 and 8 document an isolated content modification and rejection at event #1. Figures 9-11 show an intact baseline of 162 entries, deletion of event #1 from an isolated database, and a broken link detected at event #2. This supplied deletion demonstration removes the first entry; it is not evidence of a separate intermediate-entry deletion experiment. Intermediate deletion would likewise break the next surviving link unless hashes were recomputed.

The administrator verification endpoint is protected by `security.manage` and CSRF validation. The verification function reads historical records without repairing them. On an INTACT result, the endpoint appends an `audit_integrity_verified` event after the scan; therefore the displayed checked count excludes that newly appended record. Failed verification does not append such a success record. Figure 21 shows a later intact result with 221 checked entries.

### 4.3 Limits of the mechanism

This chain is unkeyed. Someone who can rewrite the database and recompute all subsequent hashes can construct a self-consistent replacement history. Deleting only the final entry or an entire trailing suffix leaves no following link to fail; even an empty initialized journal is returned as intact. The implementation has no independently trusted external head, signature, or authenticated checkpoint to detect that truncation. It also cannot prove that omitted events were ever logged, that the host clock was correct, or that mutable alert read-status fields were preserved.

Externally protected checkpoints, signed digests, independent log shipping, and restricted database access could strengthen assurance, but they are not claimed as implemented here. SHA-512 chaining detects certain alterations; it neither prevents database writes nor establishes nonrepudiation.

## 5. Security Logs explorer and export

The administrator interface at `/admin/security-logs` uses `security.manage`. Filters can be combined by related user, UTC start/end dates, and event type. A related-user filter matches either actor or target. Dates are parsed as calendar dates: the start is inclusive midnight UTC and the selected end date becomes an exclusive boundary on the following day. Invalid users, event types, dates, ranges, and pagination values are rejected.

The actual filtering fragment in `modules/security_log_explorer.py` is:

```python
if filters.user_id is not None:
    conditions.append("(e.user_id = ? OR e.target_user_id = ?)")
    parameters.extend((filters.user_id, filters.user_id))
if filters.start_utc:
    conditions.append("e.created_at >= ?")
    parameters.append(filters.start_utc)
if filters.end_utc:
    conditions.append("e.created_at < ?")
    parameters.append(filters.end_utc)
if filters.event_type:
    conditions.append("e.event_type = ?")
    parameters.append(filters.event_type)
```

These are bound SQL values. Results are ordered by timestamp descending and ID descending, with page sizes of 25 or 50. Browsing, filtering, and pagination do not rewrite historical entries. Figures 3 and 4 show filtering by `audit_integrity_verified`; Figure 6 combines ADMIN with `audit_log_exported`. Date controls are visible, but a successful nonempty date-filter demonstration is not present in the supplied evidence.

CSV export uses a CSRF-protected POST to `/admin/security-logs/export`. It exports the complete filtered result rather than just the current page, up to 10,000 rows; oversized exports are rejected. The output contains nine human-readable columns, UTF-8 with BOM, and CRLF line endings. Values beginning with formula-like characters after whitespace are prefixed with an apostrophe to reduce spreadsheet formula interpretation.

Figure 5 shows the exported journal opened in Excel, including three data rows. Figure 6 records the corresponding export with `records=3` and the selected filters. This demonstrates export evidence; no original CSV file was supplied for independent byte-level inspection. The CSV omits hash columns and is a reporting extract, not a self-verifying copy of the complete chain.

`modules/admin.py` selects export rows before recording the export event. The following authentic excerpt explains the audit metadata:

```python
record_security_event(
    connection,
    "audit_log_exported",
    "Security log CSV generated; "
    f"records={len(events)}; "
    f"filters={security_log_explorer.describe_filters(filters)}.",
    actor_id=g.user["id"],
    outcome="SUCCESS",
    now=now,
)
```

Export auditing records generation, not proof that the recipient saved or opened the download. Earlier entries remain unchanged while the journal gains a new event.

## 6. Security detection rules

### 6.1 Repeated failed password attempts

`failed_login_burst` considers FAILURE `login_failure` events within an inclusive rolling 300-second window ending at the triggering event. Five matching rows produce a HIGH alert. Known accounts correlate by `target_user_id`; unknown accounts use the exact `login_failure:<64-hex-digest>` description. That digest is SHA-256 of the stripped, case-folded username, not a password hash and not guaranteed anonymization.

The constants below are copied from `security/threat_detection.py`:

```python
FAILED_LOGIN_RULE = "failed_login_burst"
ADMIN_ABUSE_RULE = "mass_account_disabling"
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SECONDS = 300
ADMIN_ABUSE_THRESHOLD = 3
ADMIN_ABUSE_WINDOW_SECONDS = 600
```

The login flow checks CSRF, honeypot, and Turnstile before password processing. CAPTCHA rejection and honeypot events therefore do not automatically count as password failures. Active throttles can stop processing before another `login_failure` is recorded. Account/IP throttling uses a separate 15-minute window and lockout duration, with default limits of five and twenty failures respectively. Configured lower limits can prevent five password failures from accumulating; these preventive settings and the fixed correlation threshold are distinct controls.

Figure 13 shows a lockout countdown of 13:56 and a Turnstile test widget. This is laboratory evidence, not proof of production CAPTCHA configuration. Figures 14 and 15 show the HIGH alert, five evidence events #165-#169, target `agent01` (#5), trigger #169, and UTC creation time 2026-12-04T21:47:10Z.

### 6.2 Administrator account disabling

`mass_account_disabling` selects successful `user_blocked` and `user_deleted` events by the same acting user within an inclusive 600-second window. It counts distinct target accounts, so blocking and deleting one account does not count as two accounts. The administrative action path enforces privileges; the detector relies on these attributed journal events rather than independently proving the actor's historical role.

The following authentic fragment follows selection of the candidate events:

```python
target_ids = list(dict.fromkeys(row["target_user_id"] for row in rows))
if len(target_ids) < ADMIN_ABUSE_THRESHOLD:
    return None
```

Automatic `account_temporarily_locked` events are excluded because they are a different event type and do not represent successful administrative account-disabling actions. Figures 16 and 17 show the CRITICAL alert: ADMIN, three distinct targets `editor01` (#3), `editor02` (#4), and `reader01` (#7), evidence #172-#174, trigger #174, and UTC creation time 2026-12-04T21:51:29Z. The screenshots do not establish a separate successful user-deletion scenario.

### 6.3 Trigger timing and deduplication

Detection runs synchronously when the central logger appends one of the three supported event types. There is no background polling claim. `_create_alert()` suppresses another alert when the same rule and correlation key already have an alert created at or after the window cutoff. Suppression does not depend on whether the previous alert was read. A new qualifying event after that suppression interval can create a new alert. Existing alerts retain their original evidence snapshot rather than accumulating every later matching event.

The suppression query has a lower time bound without an upper bound, so this implementation assumes normally chronological insertion. Backdated records are not presented as a fully supported replay mechanism.

## 7. In-application security alerts

`security_alerts` persists the rule, severity, title, description, correlation key, actor/target IDs, triggering event ID, matching count, JSON evidence IDs, affected user IDs, UTC creation time, read flag, and read time. Supported severities are HIGH and CRITICAL. List and detail pages are guarded by `security.manage`; the existing five-role model gives this administrative capability without an Auditor role.

Unread badges use the count of stored rows with `is_read = 0`. Mark-as-read is a CSRF-protected POST and changes `is_read` and `read_at_utc` in a transaction. The state is shared for the alert, not a per-administrator acknowledgement history. Figures 18 and 19 show two persisted alerts with one remaining unread, in Polish and English respectively. Figure 20 shows HTTP 403 at the Security Logs route; the screenshot itself does not identify the denied user's role.

Alert creation appends `security_alert_triggered` through the same SHA-512 logger. The following authentic excerpt from `_create_alert()` shows that journal linkage:

```python
record_security_event(
    connection,
    "security_alert_triggered",
    f"Security alert triggered; rule_id={rule_id}; severity={severity}; "
    f"triggering_event_id={event['id']}; matching_count={count}.",
    actor_id=actor_user_id,
    actor_type="USER" if actor_user_id is not None else "SYSTEM",
    target_user_id=target_user_id,
    outcome="SUCCESS",
    now=_parse_event_time(event["created_at"]),
)
```

SUCCESS here means the alert-generation operation succeeded, not that the suspicious activity was harmless. The separate alert row, evidence JSON, and read status are not themselves included in the hash-chain calculation. Mark-as-read does not append a dedicated journal event in the inspected route. Variant 10 notifications remain in the application; no external SIEM delivery or webhook reception is claimed.

## 8. Manual verification and results

This section summarizes the supplied Task11.2 evidence. No attack simulations, application requests, password changes, journal writes, or destructive demonstrations were executed for report preparation.

| Scenario | Observed result | Evidence |
| --- | --- | --- |
| Initial intact journal | 152 successfully checked entries | Figure 2 |
| Journal operation history | Two successful verification rows visible | Figures 3-4 |
| CSV generation | Three exported rows in Excel and audited count of three | Figures 5-6 |
| Isolated content modification | Event #1 modified; content mismatch at #1, zero entries validated | Figures 7-8 |
| Isolated deletion baseline | 162 entries intact | Figure 9 |
| Isolated deletion | Event #1 removed; invalid predecessor link at #2 | Figures 10-11 |
| Notification appearance | Unread badge shows one | Figure 12 |
| Preventive lockout | Retry countdown displayed | Figure 13 |
| Failed-login correlation | HIGH alert, five evidence events | Figures 14-15 |
| Administrative disabling | CRITICAL alert, three distinct affected users | Figures 16-17 |
| Read acknowledgement | Two stored alerts, one unread; language switch preserves visible state | Figures 18-19 |
| Restricted journal access | HTTP 403 at journal route | Figure 20 |
| Later intact journal | 221 entries checked at 2026-12-04T22:23:05Z | Figure 21 |

The isolated-database console messages explicitly identify the modification and deletion demonstrations. Browser ports 5001 and 5002 in the originals support that separation; the report does not infer a production database alteration. The later intact result is a separate observed state, not evidence that tampered copies were repaired. Counts differ because captures were made at different points in the supplied verification sequence.

Evidence limits: the SQLite hash columns are visible in Figure 22 but their long values are truncated; no tail-deletion experiment is shown; no screenshot proves a separate middle-row deletion, nonempty date-filter query, alert deduplication experiment, or deletion-triggered administrative alert. These behaviors are distinguished from source-supported explanations.

## 9. Evidence and screenshots

All 21 original source PNGs and the supplementary `db.PNG` were readable and visually inspected. The original series is reproduced once below in numeric suffix order, from DV30 through DV320; this keeps the before/after sequences together. Figures 1-11 support integrity and export, Figures 12-17 support detection, Figures 18-19 support acknowledgement and localization, Figure 20 supports access restriction, and Figure 21 supplies the final integrity observation. Figure 22 adds direct SQLite storage evidence. The PDF uses dedicated wide evidence pages to preserve screenshot readability.

Only report copies are used. Browser chrome containing unrelated personal bookmarks is covered with an opaque privacy mask in DV37, DV38, DV312, and DV319. Machine/user shell prompt lines are masked in DV36 and DV39. The masked password field in DV312 is additionally covered to remove credential-length information. Application results, error reasons, counts, and evidence IDs are preserved. No original screenshot was altered and no application result was recreated.

![Figure 1](screenshots/module3/DV30.png)

*Figure 1. Administrator Security Settings provides the SHA-512 journal verification control and explains that verification does not repair the chain.*

![Figure 2](screenshots/module3/DV31.png)

*Figure 2. Intact journal result: 152 checked entries at 2026-11-30T14:56:26Z.*

![Figure 3](screenshots/module3/DV32.png)

*Figure 3. Security Logs filtered by audit_integrity_verified, with related-user, UTC date, event-type, page-size, verification, and CSV controls visible.*

![Figure 4](screenshots/module3/DV33.png)

*Figure 4. Horizontal journal detail confirms SUCCESS outcomes for the two displayed integrity-verification records.*

![Figure 5](screenshots/module3/DV34.png)

*Figure 5. Exported security journal opened in Excel with nine column headings and three data rows; narrow spreadsheet columns truncate some values in this original capture.*

![Figure 6](screenshots/module3/DV35.png)

*Figure 6. Combined ADMIN and audit_log_exported filters display the successful export record, including records=3 and the original export filters.*

![Figure 7](screenshots/module3/DV36.png)

*Figure 7. Console evidence states that only an isolated database was modified: event #1 gained an ISOLATED TAMPERING DEMONSTRATION marker.*

![Figure 8](screenshots/module3/DV37.png)

*Figure 8. Verification of the modified copy rejects event #1 because its protected content no longer matches the stored hash; zero preceding entries were validated.*

![Figure 9](screenshots/module3/DV38.png)

*Figure 9. Separate intact baseline for the deletion demonstration: 162 entries checked at 2026-12-04T21:41:10Z.*

![Figure 10](screenshots/module3/DV39.png)

*Figure 10. Console evidence identifies deletion of event #1 from an isolated database only.*

![Figure 11](screenshots/module3/DV310.png)

*Figure 11. After deletion, verification identifies event #2 as the first affected entry because its predecessor link is invalid.*

![Figure 12](screenshots/module3/DV311.png)

*Figure 12. Administrator overview displays one unread Security Alert in navigation badges.*

![Figure 13](screenshots/module3/DV312.png)

*Figure 13. Laboratory login page displays a 13:56 retry countdown for agent01 and a successful Turnstile test widget; credential field and unrelated browser chrome are masked.*

![Figure 14](screenshots/module3/DV313.png)

*Figure 14. Security Alerts lists one unread HIGH failed_login_burst notification.*

![Figure 15](screenshots/module3/DV314.png)

*Figure 15. Failed-login alert details identify agent01 (#5), five evidence events #165-#169, and triggering event #169.*

![Figure 16](screenshots/module3/DV315.png)

*Figure 16. Two unread alerts are present: CRITICAL mass_account_disabling and HIGH failed_login_burst.*

![Figure 17](screenshots/module3/DV316.png)

*Figure 17. Administrative alert details identify ADMIN, three distinct targets, evidence #172-#174, and triggering event #174.*

![Figure 18](screenshots/module3/DV317.png)

*Figure 18. Polish alert list retains two stored alerts while failed_login_burst is read and mass_account_disabling remains unread.*

![Figure 19](screenshots/module3/DV318.png)

*Figure 19. English alert list shows the same two-alert, one-unread state and available mark-as-read action.*

![Figure 20](screenshots/module3/DV319.png)

*Figure 20. HTTP 403 Access Denied response at the administrator Security Logs route; the capture does not establish the denied identity's role.*

![Figure 21](screenshots/module3/DV320.png)

*Figure 21. Later administrator verification confirms an intact journal with 221 checked entries at 2026-12-04T22:23:05Z.*

![Figure 22](screenshots/module3/db.png)

*Figure 22. SQLite query displays ten journal records (IDs 150-141) with previous_hash and entry_hash columns, login/session events, and legacy rows; long digest cells are visibly truncated.*

## 10. Answers to control questions

### 10.1 Why use established logging libraries and SIEM solutions?

Maintained logging libraries provide reusable formatting, filtering, handlers, and error-handling behavior. SIEM products add collection, indexing, correlation, and investigation across systems. Recreating these capabilities requires sustained work on reliability, scaling, retention, access control, and interoperability. NIST's enterprise log-management guidance [2] provides a useful basis for planning those responsibilities. DoomVault's fixed rules are inspectable for education, but do not replace distributed collection or an operational monitoring team.

### 10.2 Why must passwords, including incorrectly entered passwords, never be logged?

A wrong password can still be a valid credential for another service or reveal most of the intended secret. Logs are often retained, copied, exported, and accessed by more people than the credential store. Recording password text creates another disclosure path and undermines data minimization. Investigators need an outcome and appropriate identity context, not the attempted secret. DoomVault records failed-attempt metadata and a normalized-username correlation digest; this digest must not be confused with recording a password.

### 10.3 What is log injection?

Log injection is the manipulation of recorded structure through untrusted input, such as a username containing a newline followed by a forged success entry. Separating fields, validating identifiers, bounding values, replacing control characters, and escaping display output reduce this risk. DoomVault uses structured SQLite rows and `_bounded_log_value()` for text. Spreadsheet formula injection is a related export concern addressed separately by `_safe_csv_cell()`. Neither mechanism authorizes logging secrets.

### 10.4 How does the integrity mechanism detect changes or deletion, and how can it be bypassed?

Verification recalculates each event's canonical SHA-512 digest and compares its predecessor hash with the last verified digest. Editing content without recomputation causes a content mismatch; deleting a first or intermediate record breaks the next surviving link. The supplied isolated-copy demonstrations show both a content mismatch and a missing-first-record link failure. An attacker with full rewrite access can recompute the chain. Tail truncation also remains undetected because no externally trusted terminal digest exists. Protected external checkpoints or signatures would be additional controls, not existing DoomVault guarantees.

## 11. Final conclusions - Modules 1-3

Module 1 establishes identity and access boundaries through Argon2id credential handling, temporary-credential workflows, password policy, server-side sessions, and five-role authorization. These controls govern access to the dossier and incident workflows. The earlier project report documents these foundations; this task did not rerun their verification.

Module 2 adds preventive and deception mechanisms: server-side Turnstile checks, honeypot handling, account/IP throttling, non-authenticating canary identities, and DNS-decoy support. Source code includes an optional validated outbound Canarytokens request path; this report does not establish that it was configured, delivered a notification, or received a webhook. No canary was triggered during report preparation.

Module 3 makes relevant activity inspectable. Persistent contextual events support filtering and export; the SHA-512 chain exposes certain journal alterations; two correlation rules surface repeated failed authentication and concentrated administrative account disabling. Supplied evidence shows successful journal scans, isolated-copy tamper detection, CSV generation, both alert severities, acknowledgement state, and an access-denied response.

Together the modules demonstrate defense in depth: access checks and bot controls constrain activity, while the journal and alerts support subsequent detection and investigation. The educational outcome is a traceable relationship between an application action, its journal entry, correlated evidence, and an administrator notification. Limits remain explicit: local database trust, unkeyed chaining, undetectable tail truncation, mutable alert state, and no demonstrated centralized SIEM integration. The project is a laboratory application, not evidence of immunity to attacks or a compliance certification.

## 12. References and repository

Official technical references were checked on 4 December 2026. Local source paths identify the implementation reviewed; source inspection is not a new runtime test result.

1. OWASP, Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
2. K. Kent and M. Souppaya, NIST SP 800-92, Guide to Computer Security Log Management, September 2006. https://csrc.nist.gov/pubs/sp/800/92/final
3. OWASP, Top 10. https://owasp.org/Top10/
4. Python documentation, hashlib - Secure hashes and message digests. https://docs.python.org/3/library/hashlib.html
5. SQLite documentation, Appropriate Uses For SQLite. https://www.sqlite.org/whentouse.html
6. DoomVault repository: https://github.com/Jay-S99/CyberSec_Lab . This URL is recorded in the existing project report; remote availability and the latest published revision were not checked.
7. Local implementation: `schema.sql`, `security/security_log.py`, `security/audit_integrity.py`, `security/threat_detection.py`, `modules/security_log_explorer.py`, `modules/admin.py`, `auth/login.py`, `auth/login_protection.py`, and relevant permission/canary helpers.
8. Earlier local report: `docs/project_report.md`, used for the Module 1 summary and repository reference. Supplied evidence: DV30.png through DV320.png and supplementary db.PNG in the CyberSecLab parent directory, 22 PNGs.

The evidence set contains all 22 referenced screenshots. The original exported CSV is not included; its generation and spreadsheet view are documented by the captured evidence.
