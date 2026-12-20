# PiCanary V2

PiCanary V2 is a Raspberry Pi-based honeypot and lightweight SIEM-style security monitoring platform.

It collects OpenCanary JSON logs, normalizes them into structured security events, evaluates risk, correlates related activity into incidents, and provides a SOC-style dashboard for analyst review.

> PiCanary is an educational defensive-security project intended only for authorized environments. It is not an enterprise SIEM replacement.

[![Detection lab tests](https://github.com/K4m33r/picanary-v2/actions/workflows/lab.yml/badge.svg)](https://github.com/K4m33r/picanary-v2/actions/workflows/lab.yml)

## Which logins triggered an alert?

Nine failed logins appear in this [offline lab](soc-lab/). Only one source crosses the threshold in a fixed five-minute window. Watch the counter reset at 10:05 UTC and see why the second source slips through.

![Synthetic login replay with the third failure highlighted at 10:03:15 UTC](docs/replay.gif)

[Download the replay](https://raw.githubusercontent.com/K4m33r/picanary-v2/main/soc-lab/PiCanary.html) · [Read the investigation](soc-lab/PiCanary-Case.md) · [Compare the KQL counts](soc-lab/comparison.kql)

Open the downloaded HTML file locally, select **EN** and press **Replay**. The [lab notes](soc-lab/) cover the Azure validation and its limits.

## SOC dashboard

![PiCanary dashboard with incident and event tables](docs/dashboard.png)

*Dashboard template rendered with illustrative data. The two example incidents are separate from the single alert in the replay.*

## Architecture

![OpenCanary HTTP logs flow through normalization, SQLite and correlation to Flask for review](docs/pipeline.svg)

The dashboard listens only on `127.0.0.1:5001` and is intended to be accessed through an SSH tunnel.

## Main Features

### Event normalization

OpenCanary JSON records are converted into structured security events containing:

- Event UUID and UTC timestamp
- Sensor identifier
- Source and destination addresses and ports
- OpenCanary log type and normalized event type
- HTTP method, path, query, and user agent
- Attempted username
- SHA-256 credential hash
- Outcome, verdict, confidence, and risk
- Allowlist status and matched rule
- Sanitized raw-event JSON
- Raw-event integrity hash

Plaintext passwords are removed before raw event data is stored.

### Security classification

PiCanary separates four security concepts:

| Field | Meaning |
|---|---|
| Outcome | What happened technically |
| Verdict | Security interpretation |
| Confidence | Certainty from 0 to 100 |
| Risk score | Estimated severity from 0 to 100 |

Supported verdicts include `BENIGN`, `SUSPICIOUS`, `MALICIOUS`, and `UNKNOWN`.

Risk levels:

```text
0-29    LOW
30-59   MEDIUM
60-84   HIGH
85-100  CRITICAL
```

### Allowlist awareness

Trusted IP addresses can be stored in the database allowlist.

Allowlisted activity is still recorded and analyzed, but it can receive a different verdict and risk score from unknown-source activity.

### Incident correlation

The correlator groups related events using:

- Source IP
- Destination port
- Time proximity
- Event type
- Repetition pattern
- Allowlist status

The current implementation supports:

- Allowlisted HTTP activity
- Authentication activity
- Rapid brute-force detection
- Web-path scan detection
- Suspicious HTTP activity

### Analyst workflow

Supported analyst decisions:

- `UNREVIEWED`
- `TRUE_POSITIVE`
- `FALSE_POSITIVE`
- `TRUE_NEGATIVE`
- `CONFIRMED_MISSED`

Analyst reviews include the verdict, analyst name, investigation note, review timestamp, and incident status update.

### SOC dashboard

The Flask dashboard displays:

- Overview statistics
- Correlated incidents
- Normalized events
- Risk levels and security verdicts
- Allowlist entries
- Correlation summaries
- Analyst review forms
- Analyst review history

## V1 to V2 Evolution

### PiCanary V1

```text
OpenCanary
    |
    v
Python analyzer
    |
    v
SQLite events
    |
    v
Flask dashboard
```

### PiCanary V2

```text
OpenCanary
    |
    v
Event normalizer
    |
    v
Structured events
    |
    v
Risk classification
    |
    v
Incident correlation
    |
    v
Analyst investigation
    |
    v
SOC dashboard
```

The original V1 version remains available through the `v1.0.0` Git tag.

## Repository Structure

```text
PiCanary/
├── analyzer/
│   ├── normalizer.py
│   └── correlator.py
├── config/
│   └── opencanary.conf.example
├── dashboard/
│   ├── app.py
│   └── templates/
│       └── index.html
├── sample-logs/
│   └── example-login-event.json
├── sql/
│   ├── schema_v1.sql
│   └── seed_rules_v1.sql
├── systemd/
│   ├── picanary-v2-normalizer.service
│   ├── picanary-v2-correlator.service
│   └── picanary-v2-dashboard.service
├── .gitignore
├── CHANGELOG.md
├── LICENSE
├── README.md
├── requirements.txt
└── SECURITY.md
```

## Requirements

Recommended environment:

- Raspberry Pi 4 or compatible Linux system
- 64-bit Linux
- Python 3.10 or newer
- OpenCanary
- SQLite
- Python virtual-environment support
- systemd
- SSH access

Expected OpenCanary log path:

```text
/var/tmp/opencanary.log
```

Default installation path:

```text
/opt/picanary-v2
```

## Installation

### 1. Install dependencies

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip sqlite3
```

OpenCanary must be installed and configured separately.

### 2. Create the service account

```bash
sudo useradd \
  --system \
  --home /opt/picanary-v2 \
  --shell /usr/sbin/nologin \
  picanary
```

Skip this step if an appropriate service account already exists.

### 3. Copy the project

```bash
sudo mkdir -p /opt/picanary-v2
sudo cp -R . /opt/picanary-v2/

sudo mkdir -p \
  /opt/picanary-v2/data \
  /opt/picanary-v2/logs

sudo chown -R picanary:picanary /opt/picanary-v2
```

### 4. Create the Python environment

```bash
sudo -u picanary \
  python3 -m venv \
  /opt/picanary-v2/venv

sudo -u picanary \
  /opt/picanary-v2/venv/bin/pip \
  install -r /opt/picanary-v2/requirements.txt
```

### 5. Create the database

```bash
sudo -u picanary \
  sqlite3 /opt/picanary-v2/data/picanary_v2.db \
  < /opt/picanary-v2/sql/schema_v1.sql

sudo -u picanary \
  sqlite3 /opt/picanary-v2/data/picanary_v2.db \
  < /opt/picanary-v2/sql/seed_rules_v1.sql
```

Check database integrity:

```bash
sqlite3 \
  /opt/picanary-v2/data/picanary_v2.db \
  "PRAGMA integrity_check;"
```

Expected result:

```text
ok
```

### 6. Install the systemd services

```bash
sudo cp \
  /opt/picanary-v2/systemd/picanary-v2-normalizer.service \
  /opt/picanary-v2/systemd/picanary-v2-correlator.service \
  /opt/picanary-v2/systemd/picanary-v2-dashboard.service \
  /etc/systemd/system/

sudo systemctl daemon-reload

sudo systemctl enable --now \
  picanary-v2-normalizer.service \
  picanary-v2-correlator.service \
  picanary-v2-dashboard.service
```

Check status:

```bash
for service in \
  picanary-v2-normalizer \
  picanary-v2-correlator \
  picanary-v2-dashboard
do
  printf "%-32s" "$service"
  systemctl is-active "$service"
done
```

## Dashboard Access

Create an SSH tunnel from the management computer:

```bash
ssh -L 5001:127.0.0.1:5001 picanary@192.0.2.20
```

Then open:

```text
http://127.0.0.1:5001
```

`192.0.2.20` is a documentation-only example address. Replace it with the authorized sensor address.

Do not expose port `5001` directly to an untrusted network.

## Authorized Testing

Run these tests only against a system you own or have explicit permission to test.

### Normal HTTP request

```bash
curl -s -o /dev/null \
  http://192.0.2.20:8080/index.html
```

### Controlled login attempt

```bash
curl -s -X POST \
  -d 'username=admin&password=authorized-test' \
  http://192.0.2.20:8080/index.html \
  >/dev/null
```

### Controlled brute-force pattern

```bash
for number in {1..10}; do
  curl -s -X POST \
    -d "username=root&password=test-$number" \
    http://192.0.2.20:8080/index.html \
    >/dev/null
done
```

## Service Logs

```bash
sudo journalctl -u picanary-v2-normalizer -f
sudo journalctl -u picanary-v2-correlator -f
sudo journalctl -u picanary-v2-dashboard -f
```

## Security Design

PiCanary V2 uses the following defensive design choices:

- Localhost-only dashboard
- SSH tunnel for dashboard access
- Plaintext password removal
- SHA-256 credential hashing
- Parameterized SQL queries
- Duplicate-event prevention
- Raw-event integrity hashing
- SQLite foreign-key enforcement
- SQLite WAL mode
- Allowlist awareness
- Analyst review history
- Separate event and incident tables
- Dedicated systemd service account
- Sanitized example data
- Runtime databases and logs excluded from Git

## Current Limitations

PiCanary V2 currently:

- Focuses mainly on OpenCanary HTTP events
- Uses a single sensor
- Uses SQLite
- Uses rule-based detection
- Does not inspect all network traffic
- Is not deployed inline as a firewall
- Does not automatically block sources
- Does not include Suricata or Zeek
- Does not provide enterprise authentication
- Does not support multiple tenants
- Is not a replacement for Splunk or another enterprise SIEM

OpenCanary only observes traffic that reaches the honeypot sensor.

## Planned Roadmap

Possible future improvements:

- Automated tests
- Search and filtering
- Incident detail pages and timelines
- Rule-management interface
- Notifications
- Backup automation and log rotation
- Sensor health monitoring
- Suricata EVE JSON integration
- MITRE ATT&CK mapping
- Threat-intelligence enrichment
- Multi-sensor support
- PostgreSQL support

These roadmap items are not included in the current V2 release.

## Technologies

- Raspberry Pi
- Linux
- Python
- OpenCanary
- SQLite
- SQL
- Flask
- Jinja
- HTML
- CSS
- JSON
- SSH
- systemd
- Git
- GitHub

## Release History

- `v1.0.0` — OpenCanary analyzer and event dashboard
- `v2.0.0` — Event normalization, incident correlation, and analyst workflow

## License

This project is licensed under the MIT License. See `LICENSE`.

## Disclaimer

PiCanary is provided for educational and authorized defensive-security use.

The author is not responsible for unauthorized, harmful, or unlawful use.
