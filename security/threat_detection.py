import json
import re
from datetime import timedelta

from database import format_utc, utc_now


FAILED_LOGIN_RULE = "failed_login_burst"
ADMIN_ABUSE_RULE = "mass_account_disabling"
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SECONDS = 300
ADMIN_ABUSE_THRESHOLD = 3
ADMIN_ABUSE_WINDOW_SECONDS = 600
_ACCOUNT_KEY_PATTERN = re.compile(r"^login_failure:([0-9a-f]{64})$")
_SUPPORTED_EVENT_TYPES = frozenset(
    {"login_failure", "user_blocked", "user_deleted"}
)


def evaluate_security_event(connection, event_id):
    event = connection.execute(
        "SELECT * FROM security_events WHERE id = ?", (event_id,)
    ).fetchone()
    if event is None or event["event_type"] not in _SUPPORTED_EVENT_TYPES:
        return None
    if event["event_type"] == "login_failure":
        return _evaluate_failed_login(connection, event)
    return _evaluate_administrative_abuse(connection, event)


def list_alerts(connection):
    return connection.execute(
        """
        SELECT alerts.*,
               actor.username AS actor_username,
               target.username AS target_username
        FROM security_alerts AS alerts
        LEFT JOIN users AS actor ON actor.id = alerts.actor_user_id
        LEFT JOIN users AS target ON target.id = alerts.target_user_id
        ORDER BY alerts.created_at_utc DESC, alerts.id DESC
        """
    ).fetchall()


def get_alert(connection, alert_id):
    row = connection.execute(
        """
        SELECT alerts.*,
               actor.username AS actor_username,
               target.username AS target_username
        FROM security_alerts AS alerts
        LEFT JOIN users AS actor ON actor.id = alerts.actor_user_id
        LEFT JOIN users AS target ON target.id = alerts.target_user_id
        WHERE alerts.id = ?
        """,
        (alert_id,),
    ).fetchone()
    if row is None:
        return None
    alert = dict(row)
    alert["evidence_event_ids"] = _integer_list(row["evidence_event_ids"])
    affected_ids = _integer_list(row["affected_user_ids"])
    affected_users = []
    if affected_ids:
        placeholders = ", ".join("?" for _ in affected_ids)
        users = connection.execute(
            f"SELECT id, username FROM users WHERE id IN ({placeholders})",
            affected_ids,
        ).fetchall()
        users_by_id = {user["id"]: user["username"] for user in users}
        affected_users = [
            {"id": user_id, "username": users_by_id.get(user_id)}
            for user_id in affected_ids
        ]
    alert["affected_users"] = affected_users
    return alert


def unread_alert_count(connection):
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM security_alerts WHERE is_read = 0"
    ).fetchone()
    return row["total"]


def mark_alert_read(connection, alert_id, now=None):
    cursor = connection.execute(
        """
        UPDATE security_alerts
        SET is_read = 1, read_at_utc = ?
        WHERE id = ? AND is_read = 0
        """,
        (format_utc(now or utc_now()), alert_id),
    )
    if cursor.rowcount:
        return True
    return connection.execute(
        "SELECT 1 FROM security_alerts WHERE id = ?", (alert_id,)
    ).fetchone() is not None


def _evaluate_failed_login(connection, event):
    correlation_key, condition, parameters = _failed_login_correlation(event)
    if correlation_key is None:
        return None
    cutoff = _window_cutoff(event["created_at"], FAILED_LOGIN_WINDOW_SECONDS)
    rows = connection.execute(
        f"""
        SELECT id
        FROM security_events
        WHERE event_type = 'login_failure'
          AND outcome = 'FAILURE'
          AND created_at >= ? AND created_at <= ?
          AND {condition}
        ORDER BY id
        """,
        (cutoff, event["created_at"], *parameters),
    ).fetchall()
    if len(rows) < FAILED_LOGIN_THRESHOLD:
        return None
    return _create_alert(
        connection,
        event=event,
        rule_id=FAILED_LOGIN_RULE,
        severity="HIGH",
        title="Repeated Failed Login Attempts",
        description=(
            "At least five failed password attempts targeted the same account "
            "within five minutes."
        ),
        correlation_key=correlation_key,
        actor_user_id=None,
        target_user_id=event["target_user_id"],
        matching_rows=rows,
        affected_user_ids=(
            [event["target_user_id"]] if event["target_user_id"] is not None else []
        ),
        window_seconds=FAILED_LOGIN_WINDOW_SECONDS,
    )


def _evaluate_administrative_abuse(connection, event):
    actor_id = event["user_id"]
    if actor_id is None or event["target_user_id"] is None:
        return None
    cutoff = _window_cutoff(event["created_at"], ADMIN_ABUSE_WINDOW_SECONDS)
    rows = connection.execute(
        """
        SELECT id, target_user_id
        FROM security_events
        WHERE event_type IN ('user_blocked', 'user_deleted')
          AND outcome = 'SUCCESS'
          AND user_id = ?
          AND target_user_id IS NOT NULL
          AND created_at >= ? AND created_at <= ?
        ORDER BY id
        """,
        (actor_id, cutoff, event["created_at"]),
    ).fetchall()
    target_ids = list(dict.fromkeys(row["target_user_id"] for row in rows))
    if len(target_ids) < ADMIN_ABUSE_THRESHOLD:
        return None
    return _create_alert(
        connection,
        event=event,
        rule_id=ADMIN_ABUSE_RULE,
        severity="CRITICAL",
        title="Mass Account Blocking or Deletion",
        description=(
            "One administrator blocked or deleted at least three distinct "
            "accounts within ten minutes."
        ),
        correlation_key=f"user:{actor_id}",
        actor_user_id=actor_id,
        target_user_id=event["target_user_id"],
        matching_rows=rows,
        affected_user_ids=target_ids,
        window_seconds=ADMIN_ABUSE_WINDOW_SECONDS,
        matching_count=len(target_ids),
    )


def _failed_login_correlation(event):
    if event["target_user_id"] is not None:
        return (
            f"user:{event['target_user_id']}",
            "target_user_id = ?",
            (event["target_user_id"],),
        )
    match = _ACCOUNT_KEY_PATTERN.fullmatch(event["description"])
    if match is None:
        return None, None, ()
    description = f"login_failure:{match.group(1)}"
    return f"account:{match.group(1)}", (
        "target_user_id IS NULL AND description = ?"
    ), (description,)


def _create_alert(
    connection,
    *,
    event,
    rule_id,
    severity,
    title,
    description,
    correlation_key,
    actor_user_id,
    target_user_id,
    matching_rows,
    affected_user_ids,
    window_seconds,
    matching_count=None,
):
    cutoff = _window_cutoff(event["created_at"], window_seconds)
    active = connection.execute(
        """
        SELECT 1
        FROM security_alerts
        WHERE rule_id = ? AND correlation_key = ? AND created_at_utc >= ?
        LIMIT 1
        """,
        (rule_id, correlation_key, cutoff),
    ).fetchone()
    if active is not None:
        return None

    evidence_ids = [row["id"] for row in matching_rows]
    count = matching_count if matching_count is not None else len(evidence_ids)
    cursor = connection.execute(
        """
        INSERT INTO security_alerts (
            rule_id, severity, title, description, correlation_key,
            actor_user_id, target_user_id, triggering_event_id,
            matching_event_count, evidence_event_ids, affected_user_ids,
            created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rule_id,
            severity,
            title,
            description,
            correlation_key,
            actor_user_id,
            target_user_id,
            event["id"],
            count,
            json.dumps(evidence_ids, separators=(",", ":")),
            json.dumps(affected_user_ids, separators=(",", ":")),
            event["created_at"],
        ),
    )
    from security.security_log import record_security_event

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
    return cursor.lastrowid


def _window_cutoff(created_at, seconds):
    return format_utc(_parse_event_time(created_at) - timedelta(seconds=seconds))


def _parse_event_time(value):
    from database import parse_utc

    parsed = parse_utc(value)
    if parsed is None:
        raise ValueError("Security event has an invalid UTC timestamp.")
    return parsed


def _integer_list(value):
    try:
        values = json.loads(value)
    except (TypeError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    return [item for item in values if type(item) is int and item > 0]
