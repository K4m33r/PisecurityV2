PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

INSERT OR IGNORE INTO rules (
    rule_key,
    name,
    description,
    category,
    enabled,
    severity,
    base_score,
    window_seconds,
    threshold
)
VALUES
(
    'ALLOWLIST_MATCH',
    'Allowlist Match',
    'The source IP or MAC address exists in the allowlist.',
    'TRUST',
    1,
    'LOW',
    0,
    NULL,
    NULL
),
(
    'HTTP_REQUEST',
    'HTTP Request Observed',
    'A normal HTTP request was observed by OpenCanary.',
    'HTTP',
    1,
    'LOW',
    10,
    NULL,
    1
),
(
    'HTTP_LOGIN_ATTEMPT',
    'HTTP Login Attempt',
    'A login attempt was submitted to the HTTP honeypot.',
    'AUTHENTICATION',
    1,
    'HIGH',
    60,
    NULL,
    1
),
(
    'PRIVILEGED_USERNAME',
    'Privileged Username Attempt',
    'A privileged username such as root or admin was attempted.',
    'AUTHENTICATION',
    1,
    'MEDIUM',
    15,
    NULL,
    1
),
(
    'BRUTE_FORCE_60S',
    'Rapid Brute Force',
    'Ten or more login attempts from the same source within 60 seconds.',
    'BRUTE_FORCE',
    1,
    'HIGH',
    85,
    60,
    10
),
(
    'WEB_PATH_SCAN_5M',
    'Web Path Scanning',
    'Eight or more different web paths requested by the same source within five minutes.',
    'WEB_SCAN',
    1,
    'HIGH',
    80,
    300,
    8
),
(
    'LOW_AND_SLOW_LOGIN',
    'Low and Slow Login Attack',
    'Twenty or more login attempts from the same source within 24 hours.',
    'BRUTE_FORCE',
    1,
    'HIGH',
    80,
    86400,
    20
),
(
    'PATH_TRAVERSAL',
    'Path Traversal Indicator',
    'The HTTP path contains path traversal patterns.',
    'WEB_ATTACK',
    1,
    'CRITICAL',
    95,
    NULL,
    1
),
(
    'SQL_INJECTION',
    'SQL Injection Indicator',
    'The request contains common SQL injection indicators.',
    'WEB_ATTACK',
    1,
    'CRITICAL',
    95,
    NULL,
    1
),
(
    'XSS_INDICATOR',
    'Cross-Site Scripting Indicator',
    'The request contains common cross-site scripting indicators.',
    'WEB_ATTACK',
    1,
    'HIGH',
    85,
    NULL,
    1
);

COMMIT;
