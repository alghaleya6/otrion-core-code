from pathlib import Path

import stix2

# Who made the data, and the published definition of our OT context. Fixed, so every bundle uses the same ones
DEFINED = "2026-11-05T00:00:00.000Z"
SOURCE = stix2.v21.Identity(id="identity--7f3c9a52-1d44-4c6e-9b1a-5e2f8a6d0c11", created=DEFINED, modified=DEFINED,
                            name="OT/ICS threat pipeline", identity_class="system")
OT_CONTEXT = stix2.v21.ExtensionDefinition(id="extension-definition--2b8e4f17-6a93-4d05-8c72-9f1e3d7a4b60",
                                           created=DEFINED, modified=DEFINED, created_by_ref=SOURCE.id,
                                           name="OT context", version="1.0",
                                           extension_types=["property-extension"],
                                           schema="Plain text: 'affected' lists vendor, product, versions, cvss, "
                                                  "vector, exploitability, protocol, purdue_level, sector and evidence")
FIELDS = ("vendor", "product", "versions", "cvss", "vector", "exploitability", "protocol",
          "purdue_level", "sector", "evidence")


# All the rows of one CVE -> one STIX vulnerability. STIX does not allow empty values, so they are left out
def to_vulnerability(rows):
    first = rows[0]
    references = [{"source_name": "cve", "external_id": first["cve"]}]
    for advisory in sorted({row["advisory"] for row in rows if row["advisory"]}):
        references.append({"source_name": "cisa", "external_id": advisory,
                           "url": f"https://www.cisa.gov/news-events/ics-advisories/{advisory.lower()}"})
    affected = [{field: row[field] for field in FIELDS if row[field] is not None} for row in rows]
    return stix2.v21.Vulnerability(name=first["cve"], description=first["description"] or first["cve"],
                                   created_by_ref=SOURCE.id, external_references=references,
                                   extensions={OT_CONTEXT.id: {"extension_type": "property-extension",
                                                               "affected": affected}})

# All rows -> one STIX bundle, saved as a JSON file: one vulnerability per CVE, plus SOURCE and OT_CONTEXT
def save_bundle(rows, path):
    by_cve = {}
    for row in rows:
        by_cve.setdefault(row["cve"], []).append(row)
    bundle = stix2.v21.Bundle(SOURCE, OT_CONTEXT, *[to_vulnerability(cve_rows) for cve_rows in by_cve.values()])
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(bundle.serialize(), encoding="utf-8")
    return bundle

