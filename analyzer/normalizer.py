#!/usr/bin/env python3

import argparse
import hashlib
import json
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LOG_FILE = Path("/var/tmp/opencanary.log")

DATABASE = Path(
    "/opt/picanary-v2/data/picanary_v2.db"
)

STATE_FILE = Path(
    "/opt/picanary-v2/data/normalizer_state.json"
)

SENSOR_ID = "picanary-v2"

PRIVILEGED_USERNAMES = {
    "admin",
    "root",
    "administrator",
    "test",
}


def utc_now() -> str:
    """Şu anki UTC zamanını ISO formatında döndürür."""
    return datetime.now(timezone.utc).isoformat()


def safe_integer(value: Any) -> int | None:
    """Değeri geçerli ve pozitif bir tam sayıya çevirmeye çalışır."""
    try:
        number = int(value)

        if number < 0:
            return None

        return number

    except (TypeError, ValueError):
        return None


def risk_level_from_score(score: int) -> str:
    """Risk puanını LOW, MEDIUM, HIGH veya CRITICAL yapar."""
    if score >= 85:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def open_database() -> sqlite3.Connection:
    """SQLite bağlantısını güvenli ayarlarla açar."""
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


def get_rule_id(
    connection: sqlite3.Connection,
    rule_key: str,
) -> int | None:
    """Kuralın veritabanındaki ID değerini bulur."""
    row = connection.execute(
        """
        SELECT id
        FROM rules
        WHERE rule_key = ?
          AND enabled = 1
        """,
        (rule_key,),
    ).fetchone()

    if row is None:
        return None

    return int(row["id"])


def is_ip_allowlisted(
    connection: sqlite3.Connection,
    source_ip: str,
) -> bool:
    """Kaynak IP'nin aktif allowlist kaydı olup olmadığını kontrol eder."""
    if not source_ip:
        return False

    row = connection.execute(
        """
        SELECT 1
        FROM allowlist
        WHERE entry_type = 'IP'
          AND value = ?
          AND enabled = 1
          AND (
              expires_at IS NULL
              OR expires_at > CURRENT_TIMESTAMP
          )
        LIMIT 1
        """,
        (source_ip,),
    ).fetchone()

    return row is not None


def classify_event(
    logtype: int | None,
    username: str,
    allowlisted: bool,
) -> dict[str, Any]:
    """
    Olayın güvenlik değerlendirmesini yapar.

    outcome:
        ALLOWED, OBSERVED veya FAILED

    verdict:
        BENIGN, SUSPICIOUS, MALICIOUS veya UNKNOWN
    """
    normalized_username = username.strip().lower()

    matched_rules: list[str] = []

    if allowlisted:
        matched_rules.append("ALLOWLIST_MATCH")

    if logtype == 3000:
        matched_rules.append("HTTP_REQUEST")

        if allowlisted:
            return {
                "event_type": "HTTP_REQUEST",
                "http_method": "GET",
                "outcome": "ALLOWED",
                "verdict": "BENIGN",
                "confidence": 95,
                "risk_score": 0,
                "matched_rules": matched_rules,
                "primary_rule": "ALLOWLIST_MATCH",
            }

        return {
            "event_type": "HTTP_REQUEST",
            "http_method": "GET",
            "outcome": "OBSERVED",
            "verdict": "SUSPICIOUS",
            "confidence": 50,
            "risk_score": 10,
            "matched_rules": matched_rules,
            "primary_rule": "HTTP_REQUEST",
        }

    if logtype == 3001:
        matched_rules.append("HTTP_LOGIN_ATTEMPT")

        privileged = (
            normalized_username
            in PRIVILEGED_USERNAMES
        )

        if privileged:
            matched_rules.append(
                "PRIVILEGED_USERNAME"
            )

        if allowlisted:
            score = 20

            if privileged:
                score += 10

            return {
                "event_type": "HTTP_LOGIN_ATTEMPT",
                "http_method": "POST",
                "outcome": "FAILED",
                "verdict": "SUSPICIOUS",
                "confidence": 65,
                "risk_score": score,
                "matched_rules": matched_rules,
                "primary_rule": "HTTP_LOGIN_ATTEMPT",
            }

        score = 60

        if privileged:
            score += 15

        return {
            "event_type": "HTTP_LOGIN_ATTEMPT",
            "http_method": "POST",
            "outcome": "FAILED",
            "verdict": "MALICIOUS",
            "confidence": 92,
            "risk_score": min(score, 100),
            "matched_rules": matched_rules,
            "primary_rule": "HTTP_LOGIN_ATTEMPT",
        }

    return {
        "event_type": (
            f"OPENCANARY_EVENT_{logtype}"
            if logtype is not None
            else "OPENCANARY_UNKNOWN"
        ),
        "http_method": None,
        "outcome": "OBSERVED",
        "verdict": "UNKNOWN",
        "confidence": 20,
        "risk_score": 5,
        "matched_rules": matched_rules,
        "primary_rule": None,
    }


def split_http_path(
    path_value: str,
) -> tuple[str, str]:
    """HTTP yolunu path ve query olarak ayırır."""
    path_value = path_value or ""

    path, separator, query = path_value.partition("?")

    if not separator:
        query = ""

    return path, query


def sanitize_raw_event(
    event: dict[str, Any],
    matched_rules: list[str],
) -> dict[str, Any]:
    """Ham olaydan açık parolayı çıkarır."""
    safe_event = json.loads(
        json.dumps(event)
    )

    logdata = safe_event.get("logdata")

    if isinstance(logdata, dict):
        logdata.pop("PASSWORD", None)

    safe_event["_picanary_v2"] = {
        "matched_rules": matched_rules,
        "normalized_at": utc_now(),
    }

    return safe_event


def normalize_and_save(
    connection: sqlite3.Connection,
    raw_line: str,
) -> bool:
    """Bir OpenCanary log satırını normalize edip events tablosuna yazar."""
    try:
        event = json.loads(raw_line)

    except json.JSONDecodeError:
        return False

    source_ip = str(
        event.get("src_host", "")
    ).strip()

    # OpenCanary başlangıç mesajlarında kaynak IP boş olur.
    # Bunları güvenlik olayı olarak kaydetmiyoruz.
    if not source_ip:
        return False

    logtype = safe_integer(
        event.get("logtype")
    )

    logdata = event.get("logdata", {})

    if not isinstance(logdata, dict):
        logdata = {}

    username = str(
        logdata.get("USERNAME", "")
    ).strip()

    password = str(
        logdata.get("PASSWORD", "")
    )

    credential_hash = ""

    if password:
        credential_hash = hashlib.sha256(
            password.encode("utf-8")
        ).hexdigest()

    allowlisted = is_ip_allowlisted(
        connection,
        source_ip,
    )

    classification = classify_event(
        logtype=logtype,
        username=username,
        allowlisted=allowlisted,
    )

    path, query = split_http_path(
        str(logdata.get("PATH", ""))
    )

    timestamp_utc = str(
        event.get("utc_time")
        or event.get("local_time_adjusted")
        or utc_now()
    )

    raw_event_hash = hashlib.sha256(
        raw_line.encode("utf-8")
    ).hexdigest()

    event_uuid = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            raw_event_hash,
        )
    )

    safe_event = sanitize_raw_event(
        event,
        classification["matched_rules"],
    )

    primary_rule = classification[
        "primary_rule"
    ]

    matched_rule_id = None

    if primary_rule:
        matched_rule_id = get_rule_id(
            connection,
            primary_rule,
        )

    risk_score = int(
        classification["risk_score"]
    )

    risk_level = risk_level_from_score(
        risk_score
    )

    cursor = connection.execute(
        """
        INSERT OR IGNORE INTO events (
            event_uuid,
            timestamp_utc,
            sensor_id,

            source_ip,
            source_mac,
            source_port,

            destination_ip,
            destination_port,

            protocol,
            service,
            event_type,
            logtype,

            http_method,
            http_path,
            http_query,
            http_status,
            user_agent,

            attempted_username,
            credential_hash,

            outcome,
            verdict,
            confidence,
            risk_score,
            risk_level,

            matched_rule_id,

            first_seen,
            last_seen,
            repeat_count,

            is_allowlisted,
            is_blocked,

            raw_event_hash,
            raw_event_json
        )
        VALUES (
            ?, ?, ?,
            ?, ?, ?,
            ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?,
            ?, ?, ?, ?, ?,
            ?,
            ?, ?, ?,
            ?, ?,
            ?, ?
        )
        """,
        (
            event_uuid,
            timestamp_utc,
            SENSOR_ID,

            source_ip,
            None,
            safe_integer(
                event.get("src_port")
            ),

            str(
                event.get("dst_host", "")
            ).strip(),
            safe_integer(
                event.get("dst_port")
            ),

            "TCP",
            "HTTP",
            classification["event_type"],
            logtype,

            classification["http_method"],
            path,
            query,
            None,
            str(
                logdata.get("USERAGENT", "")
            ),

            username,
            credential_hash,

            classification["outcome"],
            classification["verdict"],
            int(
                classification["confidence"]
            ),
            risk_score,
            risk_level,

            matched_rule_id,

            timestamp_utc,
            timestamp_utc,
            1,

            1 if allowlisted else 0,
            0,

            raw_event_hash,
            json.dumps(
                safe_event,
                ensure_ascii=False,
            ),
        ),
    )

    connection.commit()

    if cursor.rowcount == 0:
        return False

    print(
        f"[{risk_level}] "
        f"{source_ip} "
        f"{classification['event_type']} "
        f"outcome={classification['outcome']} "
        f"verdict={classification['verdict']} "
        f"confidence={classification['confidence']} "
        f"score={risk_score} "
        f"allowlisted={allowlisted}",
        flush=True,
    )

    return True


def load_state() -> dict[str, int] | None:
    """Daha önce kaydedilen log pozisyonunu okur."""
    if not STATE_FILE.exists():
        return None

    try:
        data = json.loads(
            STATE_FILE.read_text(
                encoding="utf-8"
            )
        )

        return {
            "inode": int(data["inode"]),
            "offset": int(data["offset"]),
        }

    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
    ):
        return None


def save_state(
    inode: int,
    offset: int,
) -> None:
    """Log dosyasındaki mevcut pozisyonu atomik biçimde kaydeder."""
    temporary_file = STATE_FILE.with_suffix(
        ".tmp"
    )

    temporary_file.write_text(
        json.dumps(
            {
                "inode": inode,
                "offset": offset,
                "updated_at": utc_now(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    temporary_file.replace(STATE_FILE)


def follow_log(
    from_start: bool,
) -> None:
    """OpenCanary log dosyasını canlı takip eder."""
    while not LOG_FILE.exists():
        print(
            "Waiting for OpenCanary log...",
            flush=True,
        )

        time.sleep(2)

    state = load_state()

    with LOG_FILE.open(
        "r",
        encoding="utf-8",
        errors="replace",
    ) as log_file:
        stat = LOG_FILE.stat()
        inode = stat.st_ino

        if from_start:
            starting_offset = 0

        elif (
            state
            and state["inode"] == inode
            and state["offset"] <= stat.st_size
        ):
            starting_offset = state["offset"]

        else:
            # İlk normal çalıştırmada yalnızca yeni olayları al.
            starting_offset = stat.st_size

        log_file.seek(starting_offset)

        print(
            f"PiCanary V2 normalizer running. "
            f"Starting offset: {starting_offset}",
            flush=True,
        )

        with open_database() as connection:
            while True:
                line = log_file.readline()

                if not line:
                    time.sleep(0.4)

                    # Log dosyası truncate edilmişse başa dön.
                    try:
                        current_size = (
                            LOG_FILE.stat().st_size
                        )

                        if current_size < log_file.tell():
                            log_file.seek(0)

                    except FileNotFoundError:
                        pass

                    continue

                normalize_and_save(
                    connection,
                    line.strip(),
                )

                save_state(
                    inode=inode,
                    offset=log_file.tell(),
                )


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Normalize OpenCanary events "
            "into the PiCanary V2 database."
        )
    )

    parser.add_argument(
        "--from-start",
        action="store_true",
        help=(
            "Process the OpenCanary log "
            "from the beginning."
        ),
    )

    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_arguments()

    try:
        follow_log(
            from_start=arguments.from_start
        )

    except KeyboardInterrupt:
        print(
            "\nPiCanary V2 normalizer stopped."
        )
