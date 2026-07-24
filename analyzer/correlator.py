#!/usr/bin/env python3

import argparse
import json
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


DATABASE = Path(
    "/opt/picanary-v2/data/picanary_v2.db"
)

SESSION_GAP_SECONDS = 1800
POLL_INTERVAL_SECONDS = 2

BRUTE_FORCE_WINDOW_SECONDS = 60
BRUTE_FORCE_THRESHOLD = 10

WEB_SCAN_WINDOW_SECONDS = 300
WEB_SCAN_PATH_THRESHOLD = 8


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def open_database() -> sqlite3.Connection:
    connection = sqlite3.connect(
        DATABASE,
        timeout=10,
    )

    connection.row_factory = sqlite3.Row

    connection.execute(
        "PRAGMA foreign_keys = ON"
    )

    connection.execute(
        "PRAGMA journal_mode = WAL"
    )

    return connection


def parse_timestamp(value: str) -> datetime:
    value = str(value).strip()

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(value)

    except ValueError:
        parsed = datetime.strptime(
            value,
            "%Y-%m-%d %H:%M:%S.%f",
        )

    if parsed.tzinfo is None:
        parsed = parsed.replace(
            tzinfo=timezone.utc
        )

    return parsed.astimezone(timezone.utc)


def format_timestamp(value: datetime) -> str:
    return value.astimezone(
        timezone.utc
    ).isoformat()


def risk_level_from_score(score: int) -> str:
    if score >= 90:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def get_pending_events(
    connection: sqlite3.Connection,
) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT e.*
        FROM events AS e

        LEFT JOIN incident_events AS ie
            ON ie.event_id = e.id

        WHERE ie.event_id IS NULL

        ORDER BY e.id ASC
        LIMIT 500
        """
    ).fetchall()


def find_open_incident(
    connection: sqlite3.Connection,
    event: sqlite3.Row,
) -> sqlite3.Row | None:
    candidates = connection.execute(
        """
        SELECT *
        FROM incidents
        WHERE source_ip = ?
          AND destination_port = ?
          AND status IN (
              'OPEN',
              'INVESTIGATING'
          )
        ORDER BY last_seen DESC
        LIMIT 10
        """,
        (
            event["source_ip"],
            event["destination_port"],
        ),
    ).fetchall()

    event_time = parse_timestamp(
        event["timestamp_utc"]
    )

    for incident in candidates:
        last_seen = parse_timestamp(
            incident["last_seen"]
        )

        difference = (
            event_time - last_seen
        ).total_seconds()

        if 0 <= difference <= SESSION_GAP_SECONDS:
            return incident

    return None


def create_incident(
    connection: sqlite3.Connection,
    event: sqlite3.Row,
) -> int:
    incident_uuid = str(uuid.uuid4())

    correlation_key = (
        f"{event['source_ip']}:"
        f"{event['destination_port']}:"
        f"{incident_uuid}"
    )

    timestamp = format_timestamp(
        parse_timestamp(
            event["timestamp_utc"]
        )
    )

    cursor = connection.execute(
        """
        INSERT INTO incidents (
            incident_uuid,
            title,
            category,
            status,

            source_ip,
            destination_ip,
            destination_port,

            first_seen,
            last_seen,

            event_count,
            risk_score,
            risk_level,
            verdict,
            confidence,

            is_blocked,

            rule_key,
            correlation_key,
            summary_json
        )
        VALUES (
            ?,
            'New Security Activity',
            'UNCLASSIFIED',
            'OPEN',

            ?, ?, ?,

            ?, ?,

            0,
            0,
            'LOW',
            'UNKNOWN',
            0,

            0,

            NULL,
            ?,
            '{}'
        )
        """,
        (
            incident_uuid,
            event["source_ip"],
            event["destination_ip"],
            event["destination_port"],
            timestamp,
            timestamp,
            correlation_key,
        ),
    )

    incident_id = int(cursor.lastrowid)

    connection.execute(
        """
        INSERT INTO analyst_reviews (
            incident_id,
            analyst_verdict,
            analyst_note,
            reviewed_by
        )
        VALUES (
            ?,
            'UNREVIEWED',
            '',
            ''
        )
        """,
        (incident_id,),
    )

    connection.commit()

    print(
        f"NEW INCIDENT: "
        f"id={incident_id} "
        f"source={event['source_ip']}",
        flush=True,
    )

    return incident_id


def link_event(
    connection: sqlite3.Connection,
    incident_id: int,
    event_id: int,
) -> bool:
    cursor = connection.execute(
        """
        INSERT OR IGNORE INTO incident_events (
            incident_id,
            event_id
        )
        VALUES (?, ?)
        """,
        (
            incident_id,
            event_id,
        ),
    )

    connection.commit()

    return cursor.rowcount > 0


def get_incident_events(
    connection: sqlite3.Connection,
    incident_id: int,
) -> list[sqlite3.Row]:
    return connection.execute(
        """
        SELECT e.*
        FROM events AS e

        INNER JOIN incident_events AS ie
            ON ie.event_id = e.id

        WHERE ie.incident_id = ?

        ORDER BY e.timestamp_utc ASC
        """,
        (incident_id,),
    ).fetchall()


def max_events_in_window(
    events: list[sqlite3.Row],
    event_type: str,
    window_seconds: int,
) -> int:
    timestamps = [
        parse_timestamp(
            event["timestamp_utc"]
        )
        for event in events
        if event["event_type"] == event_type
    ]

    if not timestamps:
        return 0

    maximum = 0
    left = 0

    for right in range(len(timestamps)):
        while (
            timestamps[right] - timestamps[left]
        ).total_seconds() > window_seconds:
            left += 1

        count = right - left + 1
        maximum = max(maximum, count)

    return maximum


def maximum_distinct_paths_in_window(
    events: list[sqlite3.Row],
    window_seconds: int,
) -> int:
    http_events = [
        event
        for event in events
        if event["http_path"]
    ]

    maximum = 0

    for start_index, start_event in enumerate(
        http_events
    ):
        start_time = parse_timestamp(
            start_event["timestamp_utc"]
        )

        paths: set[str] = set()

        for candidate in http_events[
            start_index:
        ]:
            candidate_time = parse_timestamp(
                candidate["timestamp_utc"]
            )

            difference = (
                candidate_time - start_time
            ).total_seconds()

            if difference > window_seconds:
                break

            paths.add(
                str(candidate["http_path"])
            )

        maximum = max(
            maximum,
            len(paths),
        )

    return maximum


def classify_incident(
    events: list[sqlite3.Row],
) -> dict[str, Any]:
    event_count = len(events)

    login_events = [
        event
        for event in events
        if event["event_type"]
        == "HTTP_LOGIN_ATTEMPT"
    ]

    allowlisted_count = sum(
        1
        for event in events
        if event["is_allowlisted"] == 1
    )

    all_allowlisted = (
        event_count > 0
        and allowlisted_count == event_count
    )

    any_non_allowlisted = (
        allowlisted_count < event_count
    )

    max_event_risk = max(
        (
            int(event["risk_score"])
            for event in events
        ),
        default=0,
    )

    rapid_login_count = max_events_in_window(
        events=events,
        event_type="HTTP_LOGIN_ATTEMPT",
        window_seconds=(
            BRUTE_FORCE_WINDOW_SECONDS
        ),
    )

    distinct_paths = (
        maximum_distinct_paths_in_window(
            events=events,
            window_seconds=(
                WEB_SCAN_WINDOW_SECONDS
            ),
        )
    )

    usernames = sorted(
        {
            str(
                event["attempted_username"]
            ).strip()
            for event in login_events
            if event["attempted_username"]
        }
    )

    paths = sorted(
        {
            str(event["http_path"])
            for event in events
            if event["http_path"]
        }
    )

    if (
        rapid_login_count
        >= BRUTE_FORCE_THRESHOLD
    ):
        if all_allowlisted:
            result = {
                "title": (
                    "Rapid Login Burst "
                    "from Allowlisted Source"
                ),
                "category": (
                    "BRUTE_FORCE_TEST"
                ),
                "rule_key": (
                    "BRUTE_FORCE_60S"
                ),
                "risk_score": 60,
                "verdict": "SUSPICIOUS",
                "confidence": 95,
            }

        else:
            result = {
                "title": (
                    "Rapid Brute Force "
                    "Attack Detected"
                ),
                "category": "BRUTE_FORCE",
                "rule_key": (
                    "BRUTE_FORCE_60S"
                ),
                "risk_score": 85,
                "verdict": "MALICIOUS",
                "confidence": 98,
            }

    elif (
        distinct_paths
        >= WEB_SCAN_PATH_THRESHOLD
    ):
        if all_allowlisted:
            result = {
                "title": (
                    "Web Path Scan "
                    "from Allowlisted Source"
                ),
                "category": "WEB_SCAN_TEST",
                "rule_key": (
                    "WEB_PATH_SCAN_5M"
                ),
                "risk_score": 50,
                "verdict": "SUSPICIOUS",
                "confidence": 90,
            }

        else:
            result = {
                "title": (
                    "Web Path Scanning "
                    "Detected"
                ),
                "category": "WEB_SCAN",
                "rule_key": (
                    "WEB_PATH_SCAN_5M"
                ),
                "risk_score": 80,
                "verdict": "MALICIOUS",
                "confidence": 93,
            }

    elif login_events:
        if all_allowlisted:
            result = {
                "title": (
                    "Allowlisted Login "
                    "Test Activity"
                ),
                "category": (
                    "AUTHENTICATION_TEST"
                ),
                "rule_key": (
                    "HTTP_LOGIN_ATTEMPT"
                ),
                "risk_score": max(
                    max_event_risk,
                    30,
                ),
                "verdict": "SUSPICIOUS",
                "confidence": 70,
            }

        else:
            result = {
                "title": (
                    "HTTP Login Attempts"
                ),
                "category": (
                    "AUTHENTICATION"
                ),
                "rule_key": (
                    "HTTP_LOGIN_ATTEMPT"
                ),
                "risk_score": max(
                    max_event_risk,
                    75,
                ),
                "verdict": "MALICIOUS",
                "confidence": 92,
            }

    else:
        if all_allowlisted:
            result = {
                "title": (
                    "Allowlisted HTTP Activity"
                ),
                "category": (
                    "BENIGN_ACTIVITY"
                ),
                "rule_key": (
                    "ALLOWLIST_MATCH"
                ),
                "risk_score": 0,
                "verdict": "BENIGN",
                "confidence": 95,
            }

        else:
            result = {
                "title": (
                    "HTTP Activity Observed"
                ),
                "category": (
                    "HTTP_ACTIVITY"
                ),
                "rule_key": (
                    "HTTP_REQUEST"
                ),
                "risk_score": max(
                    max_event_risk,
                    10,
                ),
                "verdict": "SUSPICIOUS",
                "confidence": 50,
            }

    result["risk_level"] = (
        risk_level_from_score(
            int(result["risk_score"])
        )
    )

    result["summary"] = {
        "event_count": event_count,
        "login_attempt_count": len(
            login_events
        ),
        "rapid_login_count_60s": (
            rapid_login_count
        ),
        "distinct_paths_5m": (
            distinct_paths
        ),
        "allowlisted_event_count": (
            allowlisted_count
        ),
        "non_allowlisted_event_count": (
            event_count
            - allowlisted_count
        ),
        "all_events_allowlisted": (
            all_allowlisted
        ),
        "any_non_allowlisted": (
            any_non_allowlisted
        ),
        "attempted_usernames": usernames,
        "requested_paths": paths,
    }

    return result


def recalculate_incident(
    connection: sqlite3.Connection,
    incident_id: int,
) -> None:
    events = get_incident_events(
        connection,
        incident_id,
    )

    if not events:
        return

    classification = classify_incident(
        events
    )

    parsed_times = [
        parse_timestamp(
            event["timestamp_utc"]
        )
        for event in events
    ]

    first_seen = format_timestamp(
        min(parsed_times)
    )

    last_seen = format_timestamp(
        max(parsed_times)
    )

    connection.execute(
        """
        UPDATE incidents
        SET
            title = ?,
            category = ?,
            first_seen = ?,
            last_seen = ?,
            event_count = ?,
            risk_score = ?,
            risk_level = ?,
            verdict = ?,
            confidence = ?,
            rule_key = ?,
            summary_json = ?,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (
            classification["title"],
            classification["category"],
            first_seen,
            last_seen,
            len(events),
            classification["risk_score"],
            classification["risk_level"],
            classification["verdict"],
            classification["confidence"],
            classification["rule_key"],
            json.dumps(
                classification["summary"],
                ensure_ascii=False,
            ),
            incident_id,
        ),
    )

    connection.commit()

    print(
        f"INCIDENT UPDATE: "
        f"id={incident_id} "
        f"events={len(events)} "
        f"category={classification['category']} "
        f"rule={classification['rule_key']} "
        f"risk={classification['risk_level']} "
        f"verdict={classification['verdict']}",
        flush=True,
    )


def process_pending_events(
    connection: sqlite3.Connection,
) -> int:
    pending_events = get_pending_events(
        connection
    )

    processed = 0

    for event in pending_events:
        incident = find_open_incident(
            connection,
            event,
        )

        if incident is None:
            incident_id = create_incident(
                connection,
                event,
            )

        else:
            incident_id = int(
                incident["id"]
            )

        linked = link_event(
            connection,
            incident_id=incident_id,
            event_id=int(event["id"]),
        )

        if not linked:
            continue

        recalculate_incident(
            connection,
            incident_id,
        )

        processed += 1

    return processed


def run_once() -> int:
    with open_database() as connection:
        return process_pending_events(
            connection
        )


def run_forever() -> None:
    print(
        "PiCanary V2 correlator running.",
        flush=True,
    )

    with open_database() as connection:
        while True:
            processed = (
                process_pending_events(
                    connection
                )
            )

            if processed:
                print(
                    f"Processed {processed} event(s).",
                    flush=True,
                )

            time.sleep(
                POLL_INTERVAL_SECONDS
            )


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Correlate PiCanary V2 events "
            "into security incidents."
        )
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help=(
            "Process pending events "
            "once and exit."
        ),
    )

    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_arguments()

    try:
        if arguments.once:
            processed_count = run_once()

            print(
                f"CORRELATOR_ONCE_COMPLETE: "
                f"{processed_count} event(s)"
            )

        else:
            run_forever()

    except KeyboardInterrupt:
        print(
            "\nPiCanary V2 correlator stopped."
        )
