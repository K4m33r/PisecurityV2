#!/usr/bin/env python3

import hashlib
import json
import sqlite3
import time
from pathlib import Path

LOG_FILE = Path("/var/tmp/opencanary.log")
DATABASE = Path("/opt/picanary/analyzer/incidents.db")


def create_database() -> None:
    with sqlite3.connect(DATABASE) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                logtype INTEGER,
                path TEXT,
                username TEXT,
                password_hash TEXT,
                user_agent TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                raw_event TEXT
            )
        """)


def calculate_risk(event: dict) -> tuple[int, str]:
    score = 10
    logtype = event.get("logtype")
    logdata = event.get("logdata", {})

    if logtype == 3000:       # Normal HTTP request
        score += 10

    if logtype == 3001:       # Login attempt
        score += 50

    username = str(logdata.get("USERNAME", "")).lower()

    if username in {"admin", "root", "administrator", "test"}:
        score += 15

    if score >= 60:
        return score, "HIGH"
    if score >= 30:
        return score, "MEDIUM"
    return score, "LOW"


def save_event(event: dict) -> None:
    source_ip = event.get("src_host", "")
    if not source_ip:
        return

    logdata = event.get("logdata", {})
    score, level = calculate_risk(event)

    password = str(logdata.get("PASSWORD", ""))
    password_hash = (
        hashlib.sha256(password.encode()).hexdigest()
        if password else ""
    )

    # Parolayı ham olay kaydından kaldır.
    safe_event = json.loads(json.dumps(event))
    if isinstance(safe_event.get("logdata"), dict):
        safe_event["logdata"].pop("PASSWORD", None)

    with sqlite3.connect(DATABASE) as db:
        db.execute("""
            INSERT INTO events (
                event_time,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
                logtype,
                path,
                username,
                password_hash,
                user_agent,
                risk_score,
                risk_level,
                raw_event
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.get("local_time_adjusted"),
            source_ip,
            event.get("src_port"),
            event.get("dst_host"),
            event.get("dst_port"),
            event.get("logtype"),
            logdata.get("PATH", ""),
            logdata.get("USERNAME", ""),
            password_hash,
            logdata.get("USERAGENT", ""),
            score,
            level,
            json.dumps(safe_event),
        ))

    print(
        f"[{level}] {source_ip} -> {event.get('dst_port')} "
        f"logtype={event.get('logtype')} "
        f"user={logdata.get('USERNAME', '-')} "
        f"score={score}",
        flush=True,
    )


def follow_log() -> None:
    while not LOG_FILE.exists():
        print("OpenCanary logu bekleniyor...", flush=True)
        time.sleep(2)

    with LOG_FILE.open("r", encoding="utf-8") as log:
        log.seek(0, 2)

        while True:
            line = log.readline()

            if not line:
                time.sleep(0.5)
                continue

            try:
                save_event(json.loads(line))
            except json.JSONDecodeError:
                continue
            except Exception as error:
                print(f"Hata: {error}", flush=True)


if __name__ == "__main__":
    create_database()
    print("PiCanary analiz motoru çalışıyor.", flush=True)
    follow_log()
