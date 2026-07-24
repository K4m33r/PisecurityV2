PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_type TEXT NOT NULL
        CHECK (entry_type IN ('IP', 'CIDR', 'MAC')),
    value TEXT NOT NULL,
    description TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1
        CHECK (enabled IN (0, 1)),
    expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(entry_type, value)
);

CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    category TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
        CHECK (enabled IN (0, 1)),
    severity TEXT NOT NULL
        CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    base_score INTEGER NOT NULL DEFAULT 0
        CHECK (base_score BETWEEN 0 AND 100),
    window_seconds INTEGER,
    threshold INTEGER,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uuid TEXT NOT NULL UNIQUE,

    timestamp_utc TEXT NOT NULL,
    sensor_id TEXT NOT NULL DEFAULT 'picanary-v2',

    source_ip TEXT,
    source_mac TEXT,
    source_port INTEGER,

    destination_ip TEXT,
    destination_port INTEGER,

    protocol TEXT,
    service TEXT,
    event_type TEXT NOT NULL,
    logtype INTEGER,

    http_method TEXT,
    http_path TEXT,
    http_query TEXT,
    http_status INTEGER,
    user_agent TEXT,

    attempted_username TEXT,
    credential_hash TEXT,

    bytes_received INTEGER,
    bytes_sent INTEGER,
    packet_count INTEGER,
    connection_duration REAL,

    session_id TEXT,
    flow_id TEXT,

    outcome TEXT NOT NULL DEFAULT 'OBSERVED'
        CHECK (
            outcome IN (
                'ALLOWED',
                'OBSERVED',
                'FAILED',
                'BLOCKED',
                'RATE_LIMITED'
            )
        ),

    verdict TEXT NOT NULL DEFAULT 'UNKNOWN'
        CHECK (
            verdict IN (
                'BENIGN',
                'SUSPICIOUS',
                'MALICIOUS',
                'UNKNOWN'
            )
        ),

    confidence INTEGER NOT NULL DEFAULT 0
        CHECK (confidence BETWEEN 0 AND 100),

    risk_score INTEGER NOT NULL DEFAULT 0
        CHECK (risk_score BETWEEN 0 AND 100),

    risk_level TEXT NOT NULL DEFAULT 'LOW'
        CHECK (
            risk_level IN (
                'LOW',
                'MEDIUM',
                'HIGH',
                'CRITICAL'
            )
        ),

    matched_rule_id INTEGER,

    first_seen TEXT,
    last_seen TEXT,
    repeat_count INTEGER NOT NULL DEFAULT 1,

    is_allowlisted INTEGER NOT NULL DEFAULT 0
        CHECK (is_allowlisted IN (0, 1)),

    is_blocked INTEGER NOT NULL DEFAULT 0
        CHECK (is_blocked IN (0, 1)),

    raw_event_hash TEXT,
    raw_event_json TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (matched_rule_id)
        REFERENCES rules(id)
        ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_uuid TEXT NOT NULL UNIQUE,

    title TEXT NOT NULL,
    category TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (
            status IN (
                'OPEN',
                'INVESTIGATING',
                'RESOLVED',
                'CLOSED'
            )
        ),

    source_ip TEXT,
    destination_ip TEXT,
    destination_port INTEGER,

    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,

    event_count INTEGER NOT NULL DEFAULT 1,

    risk_score INTEGER NOT NULL DEFAULT 0
        CHECK (risk_score BETWEEN 0 AND 100),

    risk_level TEXT NOT NULL DEFAULT 'LOW'
        CHECK (
            risk_level IN (
                'LOW',
                'MEDIUM',
                'HIGH',
                'CRITICAL'
            )
        ),

    verdict TEXT NOT NULL DEFAULT 'UNKNOWN'
        CHECK (
            verdict IN (
                'BENIGN',
                'SUSPICIOUS',
                'MALICIOUS',
                'UNKNOWN'
            )
        ),

    confidence INTEGER NOT NULL DEFAULT 0
        CHECK (confidence BETWEEN 0 AND 100),

    is_blocked INTEGER NOT NULL DEFAULT 0
        CHECK (is_blocked IN (0, 1)),

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS incident_events (
    incident_id INTEGER NOT NULL,
    event_id INTEGER NOT NULL,
    linked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (incident_id, event_id),

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    FOREIGN KEY (event_id)
        REFERENCES events(id)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS analyst_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,

    analyst_verdict TEXT NOT NULL
        CHECK (
            analyst_verdict IN (
                'UNREVIEWED',
                'TRUE_POSITIVE',
                'FALSE_POSITIVE',
                'TRUE_NEGATIVE',
                'CONFIRMED_MISSED'
            )
        ),

    analyst_note TEXT DEFAULT '',
    reviewed_by TEXT DEFAULT '',
    reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (incident_id)
        REFERENCES incidents(id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp
    ON events(timestamp_utc);

CREATE INDEX IF NOT EXISTS idx_events_source_ip
    ON events(source_ip);

CREATE INDEX IF NOT EXISTS idx_events_event_type
    ON events(event_type);

CREATE INDEX IF NOT EXISTS idx_events_risk_level
    ON events(risk_level);

CREATE INDEX IF NOT EXISTS idx_events_verdict
    ON events(verdict);

CREATE INDEX IF NOT EXISTS idx_incidents_source_ip
    ON incidents(source_ip);

CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents(status);

CREATE INDEX IF NOT EXISTS idx_incidents_risk_level
    ON incidents(risk_level);

INSERT OR IGNORE INTO schema_migrations (
    version,
    name
)
VALUES (
    1,
    'Initial PiCanary V2 database schema'
);
