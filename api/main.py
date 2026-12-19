import json
import os
import secrets
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal
from zipfile import ZipFile

from fastapi import Depends, FastAPI, HTTPException, Query, Response, Security
from fastapi.security import APIKeyHeader
from scapy.all import IP, TCP, rdpcap, sniff, wrpcap

ROOT = Path(__file__).resolve().parent.parent      # the project folder
for folder in ("discovery", "threat_intel", "correlation"):
    sys.path.insert(0, str(ROOT / folder))         # same trick as the tests

from match import read_rows  # noqa: E402
from backup import backup, list_backups, restore  # noqa: E402
from export_import import TABLES, check, export_csv, read_csv, read_tables, write_tables  # noqa: E402
from inventory import open_inventory, save_capture, save_dnp3_capture  # noqa: E402
from report import build_report, export_findings_csv, export_flags_csv, export_report_json  # noqa: E402
from advisory import SETTINGS  # noqa: E402
from ingest import ingest  # noqa: E402
from news import read_news  # noqa: E402
from modbus_decoder import LOOPBACK, MODBUS_PORT  # noqa: E402
from dnp3_decoder import DNP3_PORT  # noqa: E402

DATA = ROOT / "data"
ORG_DATA = ROOT / os.environ.get("ORG_DATA", "data")  # this organisation's own folder: inventory, report, backups
INVENTORY = ORG_DATA / "inventory.db"
THREATS = DATA / "threats.db"                         # the threat data is the same for every organisation
REPORT = ORG_DATA / "exports" / "report.json"
BACKUPS = ORG_DATA / "backups"
ZONES = ORG_DATA / "zones.json"                     # optional: each subnet's Purdue level, for AR4 (chunk 17)
CAPTURES = ROOT / "captures"
STIX = DATA / "threats_stix.json"                    # the STIX 2.1 bundle each threat update writes (Phase 5)
IFACE = os.environ.get("CAPTURE_IFACE", LOOPBACK)    # the network port to listen on; this laptop's loopback by default
FILTER = f"tcp port {MODBUS_PORT} or tcp port {DNP3_PORT}"

KEY_FILE = ORG_DATA / "api_key.txt"                  # this organisation's API key (tools/access.py; git-ignored)
API_KEY = KEY_FILE.read_text(encoding="utf-8").strip() if KEY_FILE.is_file() else ""


# Every request must carry this organisation's API key in the X-API-Key header. With no key file the API refuses every
# request, so it is never open by mistake
def check_key(key: str | None = Security(APIKeyHeader(name="X-API-Key", auto_error=False))):
    if not API_KEY or not secrets.compare_digest((key or "").encode(), API_KEY.encode()):
        raise HTTPException(401, "missing or wrong API key")


app = FastAPI(title="OT/ICS passive discovery API", dependencies=[Depends(check_key)])


# Rows in one table, or 0 when the database doesn't exist yet
def count(path, table):
    if not path.is_file():
        return 0
    return read_rows(path, f"SELECT COUNT(*) AS n FROM {table}")[0]["n"]


# When a file was last written, or None when it doesn't exist yet
def changed(path):
    if not path.is_file():
        return None
    return datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds")


# Panel 1, the status bar: is the tool up, and how much does it hold
@app.get("/status")
def status():
    return {"assets": count(INVENTORY, "assets"), "threat_rows": count(THREATS, "threats"),
            "threats_updated": changed(THREATS), "report_generated": changed(REPORT)}

# All rows of a query, or [] when the database doesn't exist yet
def rows(path, sql):
    return read_rows(path, sql) if path.is_file() else []


# Panel 3, Discovered Assets: every device and HMI in the inventory
@app.get("/assets")
def assets():
    return rows(INVENTORY, "SELECT * FROM assets ORDER BY asset_id")


# Threat intelligence as STIX 2.1: one CVE's vulnerability object from the last threat update's bundle, with its
# references and the OT context in a property extension (the demo's STIX step, chunk 6). 404 when it isn't there
@app.get("/threats/stix")
def threat_stix(cve: str):
    if STIX.is_file():
        for item in json.loads(STIX.read_text(encoding="utf-8"))["objects"]:
            if item["type"] == "vulnerability" and item["name"] == cve:
                return item
    raise HTTPException(404, f"{cve} is not in the STIX bundle of the last threat update")


# Panel 4, Threat Intelligence Feed: the newest threat rows first; with cve, only that CVE's rows (the dashboard's
# CVE details)
@app.get("/threats")
def threats(limit: int = Query(50, ge=1), cve: str | None = None):
    found = rows(THREATS, "SELECT * FROM threats ORDER BY published DESC, cve, vendor, product, versions")
    return [row for row in found if cve in (None, row["cve"])][:limit]


# Who talks to whom in the inventory: one row per link (source, destination, protocol, pairs seen), for the
# dashboard's linked assets and network map
@app.get("/links")
def links():
    return rows(INVENTORY, "SELECT * FROM communications ORDER BY source, destination, protocol")


# Panels 5 and 6: the last exposure report, with its flags
@app.get("/report")
def report():
    if not REPORT.is_file():
        raise HTTPException(404, "no report yet: run the correlation first")
    return json.loads(REPORT.read_text(encoding="utf-8"))

# Data management: a timestamped copy of the inventory in data/backups
@app.post("/data/backup")
def make_backup():
    if not INVENTORY.is_file():
        raise HTTPException(404, "no inventory to back up yet")
    return {"backup": backup(INVENTORY, BACKUPS).name}


# The backups, oldest first (names only, never full paths)
@app.get("/data/backups")
def backups():
    return [path.name for path in list_backups(BACKUPS)]


# Puts a listed backup back; the current inventory is backed up first, so a restore can be undone
@app.post("/data/restore")
def restore_backup(name: str):
    if name not in backups():
        raise HTTPException(404, f"no backup called {name}")
    return {"restored": name, "undo": restore(BACKUPS / name, INVENTORY, BACKUPS).name}



# The inventory opened read-only; 404 when there is none yet
def read_only(path):
    if not path.is_file():
        raise HTTPException(404, "no inventory yet")
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


# Every file in a folder, packed into one zip download
def zipped(folder, name):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        for file in sorted(Path(folder).iterdir()):
            archive.write(file, file.name)
    return Response(buffer.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# Data management: the inventory as JSON, or as CSV files in one zip
@app.get("/export/inventory")
def export_inventory(format: Literal["json", "csv"] = "json"):
    with closing(read_only(INVENTORY)) as db, TemporaryDirectory() as folder:
        if format == "json":
            return read_tables(db)
        export_csv(db, folder)
        return zipped(folder, "inventory.zip")


# Data management: the last report as JSON, or its findings and flags as CSV files in one zip
@app.get("/export/report")
def export_report(format: Literal["json", "csv"] = "json"):
    data = report()
    if format == "json":
        return data
    with TemporaryDirectory() as folder:
        export_findings_csv(data, Path(folder) / "findings.csv")
        export_flags_csv(data, Path(folder) / "flags.csv")
        return zipped(folder, "report.zip")


# Data management: a blank import template, the CSV files of an empty inventory (column names only)
@app.get("/export/template")
def export_template():
    with TemporaryDirectory() as folder:
        with closing(open_inventory(Path(folder) / "empty.db")) as db:
            export_csv(db, Path(folder) / "template")
        return zipped(Path(folder) / "template", "inventory_template.zip")


# Data management: replaces the inventory with an exported one. Checked first, then backed up, then written. With
# format=csv the body holds the text of assets.csv and communications.csv, read as the Phase 3 CSV import reads them
@app.post("/import")
def import_inventory(data: dict, format: Literal["json", "csv"] = "json"):
    with closing(open_inventory(INVENTORY)) as db:
        if format == "csv":
            if "assets.csv" not in data:
                raise HTTPException(422, "import rejected: the zip has no assets.csv")
            with TemporaryDirectory() as folder:
                for table in TABLES:
                    (Path(folder) / f"{table}.csv").write_text(str(data.get(f"{table}.csv") or ""), encoding="utf-8")
                data = read_csv(db, folder)
        try:
            check(db, data)
            undo = backup(INVENTORY, BACKUPS, label="_pre-import").name
            write_tables(db, data)
        except (ValueError, sqlite3.IntegrityError) as problem:
            raise HTTPException(422, str(problem))
    return {"assets": len(data["assets"]), "communications": len(data["communications"]), "undo": undo}


# Trigger: match the inventory against the threat data, rank, run the advisory rules, and save the report
@app.post("/trigger/correlate")
def trigger_correlate():
    if not (INVENTORY.is_file() and THREATS.is_file()):
        raise HTTPException(404, "needs an inventory and threat data: run discover and ingest first")
    zones = json.loads(ZONES.read_text(encoding="utf-8")) if ZONES.is_file() else {}
    data = build_report(INVENTORY, THREATS, SETTINGS | {"zones": zones})
    export_report_json(data, REPORT)
    export_findings_csv(data, REPORT.parent / "findings.csv")
    export_flags_csv(data, REPORT.parent / "flags.csv")
    return data["meta"]


# Trigger: rebuild the threat data from the saved copies (default), or fetch CISA and NVD again (online=true)
@app.post("/trigger/ingest")
def trigger_ingest(online: bool = False):
    return ingest(online)


# OT security news from four news sites, newest first: the saved copies, or fetched again (online=true). Headlines
# and links only (Phase 8 chunk 8)
@app.get("/news")
def news(online: bool = False):
    return read_news(online)


# The saved captures that can be replayed (names only)
@app.get("/captures")
def captures():
    return sorted(path.name for path in CAPTURES.glob("*.pcap*"))


# The live view of discover, for the dashboard: what it is doing now (idle, listening or decoding) and what it has heard
LIVE = {"stage": "idle", "iface": IFACE, "until": 0.0, "packets": 0, "modbus": 0, "dnp3": 0, "recent": []}
MODBUS = {1: "read coils", 2: "read discrete inputs", 3: "read holding registers", 4: "read input registers"}


# Called by sniff() for every packet it hears: counts it and keeps a short line about the last 8 Modbus or DNP3
# messages. It only reads the packet; nothing is sent
def note(packet):
    LIVE["packets"] += 1
    if IP not in packet or TCP not in packet or not bytes(packet[TCP].payload):
        return                                              # a TCP handshake or acknowledgement, no message
    data, port = bytes(packet[TCP].payload), packet[TCP].dport
    if MODBUS_PORT in (packet[TCP].sport, port):
        LIVE["modbus"] += 1
        what = "Modbus " + MODBUS.get(data[7] & 0x7F, f"function {data[7]}") if len(data) > 7 else "Modbus"
    else:
        LIVE["dnp3"] += 1
        what = "DNP3"
    what += " (request)" if port in (MODBUS_PORT, DNP3_PORT) else " (answer)"
    line = f"{datetime.now():%H:%M:%S}  {packet[IP].src} -> {packet[IP].dst}  {what}"
    LIVE["recent"] = (LIVE["recent"] + [line])[-8:]


# The live view: the stage, the seconds left and the counts so far
@app.get("/capture/live")
def capture_live():
    return LIVE | {"seconds_left": max(0, round(LIVE["until"] - time.time()))}


# Trigger: listen on IFACE for some seconds and keep what was heard as a capture file, or replay a saved
# capture; then decode and fingerprint it into the inventory. sniff() only listens, nothing is ever sent
@app.post("/trigger/discover")
def trigger_discover(seconds: int = Query(15, ge=1, le=120), pcap: str | None = None):
    if pcap is not None and pcap not in captures():
        raise HTTPException(404, f"no capture called {pcap}")
    try:
        if pcap is None:
            pcap = f"live_{datetime.now():%Y-%m-%dT%H-%M-%S}.pcap"
            CAPTURES.mkdir(exist_ok=True)
            LIVE.update(stage="listening", until=time.time() + seconds, packets=0, modbus=0, dnp3=0, recent=[])
            wrpcap(str(CAPTURES / pcap), sniff(iface=IFACE, filter=FILTER, timeout=seconds, prn=note))
        LIVE["stage"] = "decoding"
        path = str(CAPTURES / pcap)
        with closing(open_inventory(INVENTORY)) as db:
            save_capture(db, path)
            save_dnp3_capture(db, path)
    finally:
        LIVE.update(stage="idle", until=0.0)                 # back to idle even if something failed
    return {"capture": pcap, "packets": len(rdpcap(path)), "assets": count(INVENTORY, "assets"),
            "links": count(INVENTORY, "communications")}