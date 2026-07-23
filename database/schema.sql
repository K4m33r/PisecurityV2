CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                logtype INTEGER,
                path TEXT,
                user_agent TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                raw_event TEXT
            , username TEXT DEFAULT '', password_hash TEXT DEFAULT '');

CREATE TABLE sqlite_sequence(name,seq);
