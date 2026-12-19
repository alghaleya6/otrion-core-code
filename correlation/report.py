import csv
import json
from datetime import datetime
from pathlib import Path

from advisory import SETTINGS, advise
from match import BASIS_ORDER, correlate, model_key, read_rows


# Risk of one finding: CVSS base score x exploitability subscore, two decimals (0 to 39).
# None when there is no exploitability score (CVSS 4.0 rows): shown as "not scored", never made up
def risk(cvss, exploitability):
    if cvss is None or exploitability is None:
        return None
    return round(cvss * exploitability, 2)


# CVSS v3.1 severity bands, highest first: (lowest score in the band, word)
SEVERITY = [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none")]


# The severity word for a CVSS base score
def severity(cvss):
    return next(word for floor, word in SEVERITY if cvss >= floor)



# Sort key for one finding (design 2.2): scored before not scored, then risk, CVSS, match basis, CVE and device.
# Every tie is broken, so the same data always gives the same order
def finding_order(f):
    return (f["risk"] is None, -(f["risk"] or 0), -f["cvss"], BASIS_ORDER.index(f["basis"]), f["cve"], f["asset_id"])


# All findings from correlate() in one list, each with its device, risk and severity added, highest risk first
def ranked_findings(results):
    findings = [f | {"asset_id": asset_id, "risk": risk(f["cvss"], f["exploitability"]), "severity": severity(f["cvss"])}
                for asset_id, found in results.items() for f in found]
    return sorted(findings, key=finding_order)


# One line per device: its number of findings and its highest one, devices with the highest risk first.
# The findings come in rank order, so the first finding seen for a device is its top one
def device_summary(findings, asset_ids):
    summary = {a: {"asset_id": a, "findings": 0, "top_risk": None, "top_cve": None, "top_severity": None}
               for a in asset_ids}
    for f in findings:
        line = summary[f["asset_id"]]
        line["findings"] += 1
        if line["findings"] == 1:
            line["top_risk"], line["top_cve"], line["top_severity"] = f["risk"], f["cve"], f["severity"]
    return sorted(summary.values(),
                  key=lambda s: (s["top_risk"] is None, -(s["top_risk"] or 0), -s["findings"], s["asset_id"]))


# The inventory columns shown for each device in the report (design section 3)
ASSET_COLUMNS = ["asset_id", "ip", "vendor", "model", "firmware", "role", "purdue_level", "protocol"]


# One sentence saying why a finding was matched: vendor, model word, and the version test
def why(f, asset):
    start = f"vendor {asset['vendor']} and model word '{model_key(asset['model'])}' found in '{'; '.join(f['products'])}'"
    if f["basis"] == "version in range":
        return f"{start}; firmware {asset['firmware']} is inside '{f['versions']}'"
    if f["basis"] == "all versions":
        return f"{start}; the advisory covers all versions"
    if asset["firmware"]:
        return f"{start}; range '{f['versions']}' not understood, so matched by model only"
    return f"{start}; firmware not known, so matched by model only"


# One row of the findings table (design section 3)
def finding_row(rank, f, asset):
    return {"rank": rank, "asset_id": f["asset_id"], "vendor": asset["vendor"], "model": asset["model"],
            "firmware": asset["firmware"], "fingerprint_rule": asset["rule"],
            "fingerprint_confidence": asset["confidence"], "cve": f["cve"], "cvss": f["cvss"],
            "severity": f["severity"], "exploitability": f["exploitability"], "risk": f["risk"],
            "match_basis": f["basis"], "matched_products": "; ".join(f["products"]),
            "affected_versions": "; ".join(f["ranges"]), "advisory": f["advisory"], "source": f["source"],
            "published": f["published"], "evidence": why(f, asset)}


# The exposure report: meta, one line per device, the findings in rank order, and the architectural risk flags
def build_report(inventory_path, threats_path, settings=SETTINGS):
    assets = {a["asset_id"]: a for a in read_rows(inventory_path, "SELECT * FROM assets ORDER BY asset_id")}
    links = read_rows(inventory_path, "SELECT * FROM communications ORDER BY source, destination")
    ranked = ranked_findings(correlate(inventory_path, threats_path))
    flags = advise(list(assets.values()), links, ranked, settings)
    devices = [{c: assets[s["asset_id"]][c] for c in ASSET_COLUMNS} | s for s in device_summary(ranked, list(assets))]
    meta = {"generated": datetime.now().isoformat(timespec="seconds"), "assets": len(assets),
            "threat_rows": read_rows(threats_path, "SELECT COUNT(*) AS n FROM threats")[0]["n"],
            "findings": len(ranked), "flags": len(flags), "settings": settings}
    return {"meta": meta, "assets": devices,
            "findings": [finding_row(rank, f, assets[f["asset_id"]]) for rank, f in enumerate(ranked, 1)],
            "flags": flags}



# The findings columns in order; the CSV header uses it, and a row with any other column stops the export
FINDING_COLUMNS = ["rank", "asset_id", "vendor", "model", "firmware", "fingerprint_rule", "fingerprint_confidence",
                   "cve", "cvss", "severity", "exploitability", "risk", "match_basis", "matched_products",
                   "affected_versions", "advisory", "source", "published", "evidence"]


# The whole report as one JSON file
def export_report_json(report, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(report, indent=2), encoding="utf-8")


# The findings as one CSV file, one row per finding, easy to open in Excel
def export_findings_csv(report, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FINDING_COLUMNS)
        writer.writeheader()
        writer.writerows(report["findings"])


# The flags as one CSV file, one row per flag; the list of devices goes in one cell
FLAG_COLUMNS = ["rule_id", "title", "severity", "assets", "evidence", "recommendation"]


def export_flags_csv(report, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FLAG_COLUMNS)
        writer.writeheader()
        writer.writerows(f | {"assets": "; ".join(f["assets"])} for f in report["flags"])
