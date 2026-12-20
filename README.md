# OTRION: the main code

This repository holds the main code behind the thesis "OTRION: An OT/ICS Passive Asset Discovery & Threat Intelligence Correlation Platform" (IT8X99, Bahrain Polytechnic, 2026). It was copied from the full project on 19 December 2026.

Author: Alghaleya Almahmeed (alghaleya6).

OTRION listens to a copy of the traffic on an industrial network. It names the devices it hears, matches them with public vulnerability records and ranks the results. It never sends anything to a device.

## Where to find each part

| File | What it does | Thesis |
|---|---|---|
| `discovery/modbus_decoder.py` | Reads Modbus/TCP messages and pairs each answer with its question | 5.1.2, Figures 10 and 11 |
| `discovery/dnp3_decoder.py` | Reads DNP3 frames and checks every checksum | 5.1.2, Figure 12 |
| `discovery/device_profile.py` | Collects what was seen of each device | 5.1.2 |
| `discovery/fingerprint.py` | Names a device with rules FP1 to FP6 and keeps the evidence | 5.1.2, Figure 13 and Table 7 |
| `discovery/inventory.py` | Saves devices and links in SQLite | 5.1.3 |
| `discovery/backup.py`, `discovery/export_import.py` | Back up, restore, export and import the inventory | 5.1.3 |
| `threat_intel/feeds.py`, `threat_intel/ingest.py` | Download CISA advisories and NVD records, and keep a copy of each | 5.1.4 |
| `threat_intel/enrich.py` | Adds the exploitability score, Purdue level and protocol | 5.1.4, Figure 16 |
| `threat_intel/stix_out.py`, `threat_intel/threat_db.py` | Save the records as STIX 2.1 and in SQLite | 5.1.4 |
| `threat_intel/news.py` | Reads OT security news | 8.5.1 |
| `correlation/match.py` | Matches a device's vendor, model and firmware with the records | 5.1.5 |
| `correlation/report.py` | Scores and ranks the findings | 5.1.5, Figure 19 |
| `correlation/advisory.py` | Checks the design of the plant with rules AR1 to AR5 | 5.1.5, Figure 20 and Table 8 |
| `api/main.py` | The sensor's API (FastAPI) | 5.1.6, Figure 21 |
| `tests/test_correlation.py` | Tests of the matching, the scores and the design rules | 6.3 |
| `samples/` | Two short recordings from the simulated lab, Modbus and DNP3 | 5.1.1 |

## Try it

You need Python 3.10 or newer.

```
python -m pip install -r requirements.txt
```

Name the devices in the two sample recordings. No network is needed:

```
cd discovery
python
```

```python
from inventory import open_inventory, save_capture, save_dnp3_capture

db = open_inventory(":memory:")
save_capture(db, "../samples/modbus_lab.pcap")
save_dnp3_capture(db, "../samples/dnp3_lab.pcap")
for row in db.execute("SELECT asset_id, vendor, model, firmware, rule, confidence FROM assets"):
    print(*row, sep=" | ")
```

It lists the ten lab devices and the HMI. One of them, the water-tank PLC, stays unknown on purpose.

Run the tests from the main folder:

```
python -m pytest
```

90 tests pass. Another 8 are skipped, because they need the databases of the full project.

## What is not here

The dashboard, the virtual plant and the other tests are in the full project. All devices in the recordings are simulated, and their addresses exist only on one laptop.
