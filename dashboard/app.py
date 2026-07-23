#!/usr/bin/env python3

import sqlite3
from pathlib import Path

from flask import Flask, render_template

app = Flask(__name__)

DATABASE = Path("/opt/picanary/analyzer/incidents.db")


def get_database():
    connection = sqlite3.connect(DATABASE, timeout=5)
    connection.row_factory = sqlite3.Row
    return connection


@app.route("/")
def dashboard():
    with get_database() as database:
        totals = database.execute(
            """
            SELECT
                COUNT(*) AS total_events,
                COUNT(DISTINCT source_ip) AS unique_sources,
                SUM(
                    CASE
                        WHEN risk_level = 'HIGH' THEN 1
                        ELSE 0
                    END
                ) AS high_events,
                SUM(
                    CASE
                        WHEN logtype = 3001 THEN 1
                        ELSE 0
                    END
                ) AS login_attempts
            FROM events
            """
        ).fetchone()

        events = database.execute(
            """
            SELECT
                id,
                event_time,
                source_ip,
                source_port,
                destination_port,
                logtype,
                path,
                username,
                risk_score,
                risk_level
            FROM events
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()

    return render_template(
        "index.html",
        totals=totals,
        events=events,
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
