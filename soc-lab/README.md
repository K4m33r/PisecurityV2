# PiCanary Detection Lab

Download [PiCanary.html](https://raw.githubusercontent.com/K4m33r/PisecurityV2/main/soc-lab/PiCanary.html) and open it in a browser. Select EN and Replay. No installation or cloud account is needed for the prebuilt report.

**Finding:** 192.0.2.7 failed four times in the first five minutes. The replay flags the third failure at 10:03:15 UTC. [Read the investigation](PiCanary-Case.md) for a second source that illustrates a blind spot in the rule.

## Azure validation

Run comparison.kql in Azure Log Analytics to see all six source/window pairs. The query contains its own synthetic input. The six counts were checked against SQLite. Run detection.kql to show only the matching row. The UI threshold changes the offline replay only.

sentinel-rule.kql contains the separate Microsoft Sentinel rule configured in the lab. It runs every five minutes with a 30-minute lookback and a one-hour suppression period after a match. Severity is informational and incident creation is off. It filters one demo batch and deduplicates event IDs. Upload authentication was blocked, so end-to-end ingestion and scheduled alert delivery remain unverified.

## Türkçe gösterim

1. PiCanary.html dosyasını indirip Safari veya Chrome ile aç. **Tekrar oynat** düğmesine bas.
2. 192.0.2.7 adresi 10.00.35, 10.01.51 ve 10.03.15’te hatalı giriş yapıyor. Üçüncü denemede tek bir uyarı çıkıyor. Dördüncü deneme aynı olaya ekleniyor.
3. Üstteki eşik değerini 5 yap. Uyarı kayboluyor. Bu adres toplam altı kez denedi ama ilk zaman diliminde dört, ikinci dilimde iki deneme var.
4. Eşiği 2 yap. Üç uyarı görürsün. Daha düşük eşik daha çok inceleme gerektirir.

## How it works

The lab feeds 12 synthetic OpenCanary-style JSON events into the existing PiCanary V2 normalizer. SQLite counts failed HTTP logins per source IP in fixed five-minute UTC buckets. The HTML report replays those counts locally. Orange marks the first threshold crossing, blue other failed logins and green page views. The table shows newest records first. This rule is separate from the V2 risk labels.

The example has one date and second-resolution timestamps. Fixed windows can split activity across a boundary. A shared IP can represent multiple people. Check account identity and successful logins before escalating. The offline replay needs no Azure access or real traffic.

## Rebuild and verify

From the repository root with Python 3.10+ and SQLite 3.25+ run:

    cd soc-lab
    python3 lab.py
    python3 -m unittest
    node test_ui.js

Node 18+ is optional for the last command, which tests interface logic using a simulated document. Edit SAMPLES in lab.py to change the replay. Each tuple contains seconds after 10:00 UTC, final IP octet and a login flag. The SQLite database is in memory. Edit template.html for persistent interface changes.

## Interview summary

“I used the PiCanary V2 log processor to replay sample events. I counted failed logins separately for each IP address. I tested what happens when the same IP tries again after the five-minute interval ends.”

The replay uses the [normalizer](../analyzer/normalizer.py) and [SQL files](../sql/) from this repository. See the [MIT license](../LICENSE).
