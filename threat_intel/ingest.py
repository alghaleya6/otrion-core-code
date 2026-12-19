import sys

from enrich import enrich
from feeds import CACHE, ICS_KEYWORDS, LAB_CVES, read_advisories, read_nvd_rows
from stix_out import save_bundle
from threat_db import open_threats, save_threats

DATA = CACHE.parent      # the project's data folder


# Component 2 in one call: read both sources (live, or the saved copies), enrich, save to SQLite and STIX
def ingest(online=True):
    nvd_rows, nvd_failed = read_nvd_rows(online)
    cisa_rows, cisa_failed = read_advisories(online)
    rows = [enrich(row) for row in nvd_rows + cisa_rows]      # CISA last, so its fuller row wins a tie
    db = open_threats(DATA / "threats.db")
    save_threats(db, rows)
    db.close()
    save_bundle(rows, DATA / "threats_stix.json")
    cisa_done = len({row["advisory"] for row in cisa_rows})
    nvd_wanted = len(ICS_KEYWORDS) + len(LAB_CVES)
    return {"rows": len(rows), "cves": len({row["cve"] for row in rows}), "failed": nvd_failed + cisa_failed,
            "cisa": f"{cisa_done} of {cisa_done + len(cisa_failed)} advisories",      # ingestion coverage
            "nvd": f"{nvd_wanted - len(nvd_failed)} of {nvd_wanted} searches"}

# From the project folder: python threat_intel/ingest.py, or add --offline to use only the saved copies
if __name__ == "__main__":
    print(ingest(online="--offline" not in sys.argv))
