# PiCanary V1

PiCanary is a Raspberry Pi-based deception and event analysis sensor.

It uses OpenCanary to expose a controlled HTTP honeypot, records interactions as JSON events, analyzes them with a custom Python risk engine, stores normalized events in SQLite, and displays results through a Flask dashboard.

## Architecture

```text
Client
  |
  | HTTP request or login attempt
  v
OpenCanary :8080
  |
  v
/var/tmp/opencanary.log
  |
  v
Python Analyzer
  |
  v
SQLite incidents.db
  |
  v
Flask Dashboard :5000

