# Repeated HTTP login failures on a honeypot

**Case PC-01 · 18 December 2026 · UTC · Synthetic exercise**

**Decision — Review one source.** The sample contains 12 events, including nine failed HTTP logins and three page views. Only 192.0.2.7 meets the threshold of three failed logins in a fixed five-minute window. There is no evidence of a successful login in the sample.

## Evidence

| Source | 10:00–10:05 failures | 10:05–10:10 failures | Page views |
| --- | ---: | ---: | ---: |
| 192.0.2.7 | 4 | 2 | 0 |
| 192.0.2.8 | 2 | 1 | 0 |
| 192.0.2.2 | 0 | 0 | 3 |

Each interval includes its start and excludes its end. At 10:00:35 and 10:01:51 the first two failures from 192.0.2.7 appear. At **10:03:15** the local replay flags the third. The fourth at 10:04:30 raises the total to four. The next failure at 10:05:01 starts a new count.

## What I would investigate

1. Check account names and successful sign-ins around the failures. A page view alone says nothing about authentication.
2. Compare the source with known test activity and shared networks. A single IP can represent several people.
3. Escalate if a later success or unexpected account activity supports a compromise. Avoid blocking a source on this sample alone.

## Rule limitation

192.0.2.8 fails at 10:01:05, 10:03:50 and 10:05:50. These three failures span 4 minutes 45 seconds. The fixed boundary splits them 2 + 1. A rolling five-minute rule would also flag that source. Lowering the fixed threshold to two would produce three review rows across the dataset, increasing analyst workload.

## Validation

Azure Log Analytics returned six source/window rows from inline KQL data. The local SQLite replay agrees on all six failure counts. The Sentinel rule was configured for the demo table. Live ingestion was blocked at sign-in, so this report describes a simulation. No automatic Sentinel alert was verified.
