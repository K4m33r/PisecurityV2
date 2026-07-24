# Changelog

## V2.0.0

PiCanary V2 expands the original OpenCanary monitoring project into a lightweight SIEM-style security platform.

### Added

- Structured OpenCanary event normalization
- Separate V2 SQLite database
- Event UUID generation
- Raw-event integrity hashes
- Password removal from stored raw JSON
- SHA-256 credential hashing
- Event outcomes and security verdicts
- Confidence and risk scoring
- IP allowlist awareness
- Detection-rule database
- Incident correlation engine
- Rapid brute-force detection
- Web-path scan detection
- Analyst review workflow
- True-positive and false-positive tracking
- English SOC-style dashboard
- Events, Incidents, Allowlist and Reviews views
- Automatic systemd services
- Localhost-only dashboard access
- SSH tunnel access model

### Changed

- V1 event monitoring was expanded into an event-to-incident workflow.
- The V2 dashboard uses port 5001.
- Runtime components were separated into normalizer, correlator and dashboard services.

### Security

- Real databases, logs, credentials, internal IP addresses and MAC addresses are excluded.
- The dashboard remains bound to 127.0.0.1.
