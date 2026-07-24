# Security Policy

## Intended Use

PiCanary is an educational defensive-security project designed for:

- Authorized laboratories
- Personal networks
- Defensive security training
- Honeypot and SIEM concept demonstrations

Do not deploy or test this project on networks without explicit authorization.

## Sensitive Data

Do not commit the following files or information:

- OpenCanary production logs
- SQLite databases
- Real credentials or credential hashes
- Internal IP or MAC addresses
- Allowlist contents
- SSH keys
- API tokens
- Environment files

The repository includes only sanitized examples using documentation-only IP addresses.

## Reporting Security Issues

Do not publish credentials, private logs or internal network information in a public issue.

Provide a minimal description that does not expose sensitive information.
