import sqlite3
from pathlib import Path

# One row per CVE, product and version range. The last four columns are the OT context, filled in chunk 5
SCHEMA = """
CREATE TABLE IF NOT EXISTS threats (
    cve            TEXT NOT NULL,
    vendor         TEXT NOT NULL,
    product        TEXT NOT NULL,
    versions       TEXT NOT NULL,
    advisory       TEXT,            -- CISA advisory ID, empty for NVD rows
    title          TEXT,
    published      TEXT,
    cvss           REAL,
    vector         TEXT,
    sector         TEXT,
    description    TEXT,
    source         TEXT NOT NULL,   -- CISA or NVD
    exploitability REAL,
    protocol       TEXT,
    purdue_level   INTEGER,
    evidence       TEXT,            -- which rules gave the OT context
    PRIMARY KEY (cve, vendor, product, versions)
);
"""


# Opens (or creates) the threat database and makes sure the table exists
def open_threats(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    return db

# Saves rows. The same CVE, product and versions again replaces the old row, so nothing doubles
def save_threats(db, rows):
    columns = [column[1] for column in db.execute("PRAGMA table_info(threats)")]
    db.executemany(f"INSERT OR REPLACE INTO threats VALUES ({', '.join('?' * len(columns))})",
                   [[row.get(column) for column in columns] for row in rows])
    db.commit()

