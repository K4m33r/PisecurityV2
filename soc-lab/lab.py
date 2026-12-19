"""Offline demo. No network, disk database, credentials or Azure subscription."""
from pathlib import Path
import sqlite3, json
from contextlib import closing
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
from analyzer.normalizer import normalize_and_save
SAMPLES = [(8, 2, False), (35, 7, True), (65, 8, True), (111, 7, True),
           (164, 2, False), (195, 7, True), (230, 8, True), (270, 7, True),
           (301, 7, True), (325, 2, False), (350, 8, True), (398, 7, True)]

def analyse(samples):
    with closing(sqlite3.connect(':memory:')) as db:
        db.row_factory = sqlite3.Row
        for name in ('schema_v1','seed_rules_v1'):
            db.executescript((ROOT.parent/'sql'/(name+'.sql')).read_text())
        for s,ip,login in samples:
            event = dict(utc_time=f'2026-12-18T10:{s//60:02}:{s%60:02}+00:00',
                         src_host=f'192.0.2.{ip}', dst_host='192.0.2.100', dst_port=8080,
                         src_port=40000+s, logtype=3001 if login else 3000,
                         logdata={'PATH':'/login' if login else '/', 'USERNAME':'demo' if login else ''})
            normalize_and_save(db,json.dumps(event))
        return [dict(row) for row in db.execute("""
        WITH logs AS (
            SELECT substr(timestamp_utc,12,8) AS clock, source_ip AS ip,
                   strftime('%H:%M',timestamp_utc,'start of day',
                    '+' || (CAST(strftime('%H', timestamp_utc) AS INTEGER)*60 +
                    CAST(strftime('%M', timestamp_utc) AS INTEGER)/5*5) || ' minutes') AS slot,
                   CASE WHEN outcome='FAILED' AND event_type='HTTP_LOGIN_ATTEMPT'
                        THEN 1 ELSE 0 END AS failed
            FROM events
        )
        SELECT *, sum(failed) OVER (PARTITION BY ip,slot ORDER BY clock
                  ROWS UNBOUNDED PRECEDING) AS attempts FROM logs ORDER BY clock
        """)]

def kql(rows):
    data = ',\n'.join(f'  datetime(2026-12-18 {r["clock"]}), "{r["ip"]}", {r["failed"]}' for r in rows)
    return '''// Synthetic data only. Fixed UTC buckets. One result per IP per bucket.
let Events = datatable(T:datetime, Src:string, Failed:int)
[
''' + data + '''
];
Events
| summarize Failures=countif(Failed == 1) by Src, bin(T, 5m)
| where Failures >= 3
| order by T asc
'''

if __name__ == '__main__':
    rows=analyse(SAMPLES)
    (ROOT/'detection.kql').write_text(kql(rows))
    comparison=kql(rows).split('| summarize')[0]+"""| summarize Failures=countif(Failed == 1), Attempts=count() by Src, StartTime=bin(T,5m)
| order by Failures desc, StartTime asc, Src asc
| project IP=Src, UTC=format_datetime(StartTime,'HH:mm'), Failures, Result=iff(Failures >= 3, 'REVIEW', 'Below threshold'), Attempts
"""
    (ROOT/'comparison.kql').write_text(comparison)
    html=(ROOT/'template.html').read_text().replace('__DATA__',json.dumps(rows))
    (ROOT/'PiCanary.html').write_text(html)
    print(len(rows),'events;', [r for r in rows if r['attempts']==3 and r['failed']])
