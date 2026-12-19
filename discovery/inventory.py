import sqlite3
from pathlib import Path

from modbus_decoder import rdpcap, modbus_payloads, decode_all, pair_messages
from device_profile import build_profiles, dnp3_profiles_from_capture
from fingerprint import fingerprint

# Two tables: what is on the network (assets) and who talks to whom (communications)
SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id     TEXT PRIMARY KEY,   -- a device: 'ip:port/unit', an HMI: 'ip'
    ip           TEXT NOT NULL,
    protocol     TEXT NOT NULL,
    role         TEXT NOT NULL,      -- PLC, remote I/O or HMI
    purdue_level INTEGER NOT NULL,
    vendor       TEXT,
    model        TEXT,
    firmware     TEXT,
    rule         TEXT,               -- the fingerprint rule that matched (FP1, FP2, FP3)
    confidence   TEXT,
    evidence     TEXT,
    first_seen   REAL,
    last_seen    REAL
);
CREATE TABLE IF NOT EXISTS communications (
    source       TEXT NOT NULL,      -- asset_id of the client (HMI)
    destination  TEXT NOT NULL,      -- asset_id of the device
    protocol     TEXT NOT NULL,
    count        INTEGER NOT NULL,   -- request/response pairs seen
    PRIMARY KEY (source, destination, protocol)
);
"""


# Opens (or creates) the inventory file and makes sure both tables exist
def open_inventory(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    return db


# Adds a new asset, or updates one we already know
def save_asset(db, asset):
    db.execute("""INSERT OR IGNORE INTO assets VALUES (:asset_id, :ip, :protocol, :role, :purdue_level,
                  :vendor, :model, :firmware, :rule, :confidence, :evidence, :first_seen, :last_seen)""", asset)
    db.execute("""UPDATE assets SET first_seen = min(first_seen, :first_seen),
                  last_seen = max(last_seen, :last_seen) WHERE asset_id = :asset_id""", asset)
    if asset["rule"]:   # identified this time: store it (an 'unknown' never erases an earlier match)
        db.execute("""UPDATE assets SET role = :role, vendor = :vendor, model = :model, firmware = :firmware,
                      rule = :rule, confidence = :confidence, evidence = :evidence
                      WHERE asset_id = :asset_id""", asset)


# Adds the pairs seen between a client and a device to the running count
def save_link(db, source, destination, protocol, count):
    db.execute("""INSERT INTO communications VALUES (?, ?, ?, ?)
                  ON CONFLICT (source, destination, protocol) DO UPDATE SET count = count + excluded.count""",
               (source, destination, protocol, count))


# Device profiles (Modbus or DNP3) -> rows in the inventory
def save_profiles(db, profiles):
    for profile in profiles.values():
        protocol = profile["protocol"]
        device_id = f'{profile["server"]}/{profile["unit_id"]}'
        seen = {"protocol": protocol, "first_seen": profile["first_seen"], "last_seen": profile["last_seen"]}
        device = fingerprint(profile) | seen | {"asset_id": device_id, "ip": profile["server"].split(":")[0]}
        save_asset(db, device)
        for client, count in profile["clients"].items():
            hmi = {"asset_id": client, "ip": client, "role": "HMI", "purdue_level": 2,
                   "vendor": None, "model": None, "firmware": None, "rule": None, "confidence": None,
                   "evidence": f"polls a {protocol} server, so it is treated as an HMI"}
            save_asset(db, hmi | seen)
            save_link(db, client, device_id, protocol, count)
    db.commit()


# Decoded Modbus pairs (from a file or a live capture) -> rows in the inventory
def save_pairs(db, pairs):
    save_profiles(db, build_profiles(pairs))


# A saved capture file -> rows in the inventory
def save_capture(db, path):
    save_pairs(db, pair_messages(decode_all(modbus_payloads(rdpcap(path)))))



# A saved DNP3 capture file -> rows in the inventory
def save_dnp3_capture(db, path):
    save_profiles(db, dnp3_profiles_from_capture(path))

