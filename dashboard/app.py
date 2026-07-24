#!/usr/bin/env python3

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Flask,
    abort,
    redirect,
    render_template,
    request,
    url_for,
)


DATABASE = Path(
    "/opt/picanary-v2/data/picanary_v2.db"
)

ALLOWED_ANALYST_VERDICTS = {
    "UNREVIEWED",
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "TRUE_NEGATIVE",
    "CONFIRMED_MISSED",
}

app = Flask(__name__)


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


@app.template_filter("pretty_time")
def pretty_time(value: str | None) -> str:
    if not value:
        return "-"

    text = str(value).strip()

    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        parsed = datetime.fromisoformat(text)

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed.astimezone(
            timezone.utc
        ).strftime(
            "%d %b %Y, %H:%M:%S UTC"
        )

    except ValueError:
        return str(value)


def load_incidents(
    connection: sqlite3.Connection,
) -> list[dict]:
    rows = connection.execute(
        """
        SELECT
            i.*,

            COALESCE(
                (
                    SELECT ar.analyst_verdict
                    FROM analyst_reviews AS ar
                    WHERE ar.incident_id = i.id
                    ORDER BY ar.id DESC
                    LIMIT 1
                ),
                'UNREVIEWED'
            ) AS analyst_verdict,

            COALESCE(
                (
                    SELECT ar.analyst_note
                    FROM analyst_reviews AS ar
                    WHERE ar.incident_id = i.id
                    ORDER BY ar.id DESC
                    LIMIT 1
                ),
                ''
            ) AS analyst_note,

            COALESCE(
                (
                    SELECT ar.reviewed_by
                    FROM analyst_reviews AS ar
                    WHERE ar.incident_id = i.id
                    ORDER BY ar.id DESC
                    LIMIT 1
                ),
                ''
            ) AS reviewed_by

        FROM incidents AS i

        ORDER BY i.id DESC
        LIMIT 100
        """
    ).fetchall()

    incidents: list[dict] = []

    for row in rows:
        item = dict(row)

        try:
            item["summary"] = json.loads(
                item.get("summary_json") or "{}"
            )

        except json.JSONDecodeError:
            item["summary"] = {}

        incidents.append(item)

    return incidents


@app.route("/")
def dashboard():
    with open_database() as connection:
        statistics = connection.execute(
            """
            SELECT
                (
                    SELECT COUNT(*)
                    FROM events
                ) AS total_events,

                (
                    SELECT COUNT(*)
                    FROM incidents
                ) AS total_incidents,

                (
                    SELECT COUNT(*)
                    FROM incidents
                    WHERE status IN (
                        'OPEN',
                        'INVESTIGATING'
                    )
                ) AS open_incidents,

                (
                    SELECT COUNT(*)
                    FROM incidents
                    WHERE verdict = 'MALICIOUS'
                ) AS malicious_incidents,

                (
                    SELECT COUNT(*)
                    FROM incidents
                    WHERE risk_level IN (
                        'HIGH',
                        'CRITICAL'
                    )
                ) AS high_risk_incidents,

                (
                    SELECT COUNT(*)
                    FROM events
                    WHERE is_allowlisted = 1
                ) AS allowlisted_events,

                (
                    SELECT COUNT(*)
                    FROM allowlist
                    WHERE enabled = 1
                ) AS active_allowlist_entries
            """
        ).fetchone()

        incidents = load_incidents(
            connection
        )

        events = connection.execute(
            """
            SELECT
                id,
                timestamp_utc,
                source_ip,
                source_mac,
                source_port,
                destination_ip,
                destination_port,
                event_type,
                logtype,
                http_method,
                http_path,
                attempted_username,
                outcome,
                verdict,
                confidence,
                risk_score,
                risk_level,
                is_allowlisted
            FROM events
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()

        allowlist_entries = connection.execute(
            """
            SELECT
                id,
                entry_type,
                value,
                description,
                enabled,
                expires_at,
                created_at
            FROM allowlist
            ORDER BY enabled DESC, id DESC
            """
        ).fetchall()

        reviews = connection.execute(
            """
            SELECT
                ar.id,
                ar.analyst_verdict,
                ar.analyst_note,
                ar.reviewed_by,
                ar.reviewed_at,

                i.incident_uuid,
                i.title,
                i.source_ip

            FROM analyst_reviews AS ar

            INNER JOIN incidents AS i
                ON i.id = ar.incident_id

            ORDER BY ar.id DESC
            LIMIT 100
            """
        ).fetchall()

    return render_template(
        "index.html",
        statistics=statistics,
        incidents=incidents,
        events=events,
        allowlist_entries=allowlist_entries,
        reviews=reviews,
        analyst_verdicts=sorted(
            ALLOWED_ANALYST_VERDICTS
        ),
    )


@app.post("/review/<int:incident_id>")
def review_incident(incident_id: int):
    analyst_verdict = request.form.get(
        "analyst_verdict",
        "",
    ).strip()

    analyst_note = request.form.get(
        "analyst_note",
        "",
    ).strip()

    reviewed_by = request.form.get(
        "reviewed_by",
        "",
    ).strip()

    if (
        analyst_verdict
        not in ALLOWED_ANALYST_VERDICTS
    ):
        abort(
            400,
            "Invalid analyst verdict.",
        )

    if len(analyst_note) > 2000:
        abort(
            400,
            "Analyst note is too long.",
        )

    if len(reviewed_by) > 100:
        abort(
            400,
            "Analyst name is too long.",
        )

    with open_database() as connection:
        incident = connection.execute(
            """
            SELECT id
            FROM incidents
            WHERE id = ?
            """,
            (incident_id,),
        ).fetchone()

        if incident is None:
            abort(
                404,
                "Incident not found.",
            )

        connection.execute(
            """
            INSERT INTO analyst_reviews (
                incident_id,
                analyst_verdict,
                analyst_note,
                reviewed_by
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                incident_id,
                analyst_verdict,
                analyst_note,
                reviewed_by,
            ),
        )

        if analyst_verdict == "TRUE_POSITIVE":
            connection.execute(
                """
                UPDATE incidents
                SET
                    status = 'INVESTIGATING',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (incident_id,),
            )

        elif analyst_verdict in {
            "FALSE_POSITIVE",
            "TRUE_NEGATIVE",
        }:
            connection.execute(
                """
                UPDATE incidents
                SET
                    status = 'RESOLVED',
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (incident_id,),
            )

        connection.commit()

    return redirect(
        url_for("dashboard") + "#incidents"
    )


if __name__ == "__main__":
    if not DATABASE.exists():
        raise SystemExit(
            f"Database not found: {DATABASE}"
        )

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False,
    )
