"""Phase 6: the lab devices added at the start of the phase (fingerprint rule FP6, the second REF615)."""

import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "discovery"))

from fingerprint import fingerprint  # noqa: E402


# A DNP3 profile with only what the rules read: protocol, the point lists and the analog values
def dnp3_profile(binary, analog_values, protocol="dnp3"):
    return {"server": "127.0.0.22:20000", "unit_id": 3, "protocol": protocol,
            "tables": {"binary_inputs": list(range(binary)), "analog_inputs": list(range(len(analog_values)))},
            "values": {"analog_inputs": dict(enumerate(analog_values))}}


# P6-T1: FP6 names the RTU500 by its lab point layout, at medium confidence and with no firmware
def test_fp6_names_the_rtu500():
    result = fingerprint(dnp3_profile(5, [1102, 325, 58]))
    assert (result["vendor"], result["model"], result["role"], result["rule"],
            result["confidence"], result["firmware"]) == ("Hitachi Energy", "RTU500", "RTU", "FP6", "medium", None)
    assert "no public" in result["evidence"]


# P6-T2: the second REF615 has the same layout as the first, so FP5 names it too
def test_second_ref615_matches_fp5():
    result = fingerprint(dnp3_profile(3, [48, 47, 49, 4998]))
    assert (result["vendor"], result["model"], result["rule"]) == ("ABB", "Relion REF615", "FP5")


# P6-T3: no guessing. Another layout, or the same layout over Modbus, stays unknown
@pytest.mark.parametrize("binary, analog, protocol", [(4, [1, 2, 3], "dnp3"), (5, [1, 2], "dnp3"),
                                                      (5, [1102, 325, 58], "modbus")])
def test_no_guessing_on_other_layouts(binary, analog, protocol):
    result = fingerprint(dnp3_profile(binary, analog, protocol))
    assert (result["vendor"], result["rule"]) == ("unknown", None)


# ---- Chunk 2: matching the inventory against the threat table ----
sys.path.insert(0, str(ROOT / "correlation"))

from match import model_key, has_word, match_asset, correlate  # noqa: E402


# P6-T4: the key is the last word of the model, in lower case
def test_model_key():
    assert [model_key(m) for m in ("ioLogik E1212", "Modicon M221", "750-352", "RTU500")] == [
        "e1212", "m221", "750-352", "rtu500"]


# P6-T5: the key must be a whole word in the product name; punctuation next to it is fine
@pytest.mark.parametrize("key, product, found", [
    ("e1212", "iologik e1212", True), ("rtu500", "RTU500 series CMU Firmware", True),
    ("750-352", "750-352/xxx-xxx", True), ("m221", "Modicon (M221)", True),
    ("e121", "iologik e1212", False), ("ref615", "ref615r", False), ("m221", "tm221ce16r", False),
    ("e1.12", "iologik e1x12", False)])
def test_has_word(key, product, found):
    assert has_word(key, product) is found


# P6-T6: same vendor (any case) and the key match; another vendor, another model, no vendor or no model do not
def test_match_asset():
    threats = [{"vendor": "Moxa", "product": "iologik e1212", "cve": "A"},
               {"vendor": "Moxa", "product": "iologik e1242", "cve": "B"},
               {"vendor": "Other", "product": "iologik e1212", "cve": "C"},
               {"vendor": "Moxa", "product": "iologik e1200 series", "cve": "D"}]
    assert [t["cve"] for t in match_asset({"vendor": "Moxa", "model": "ioLogik E1212"}, threats)] == ["A"]
    assert [t["cve"] for t in match_asset({"vendor": "MOXA", "model": "ioLogik E1212"}, threats)] == ["A"]
    for nobody in ({"vendor": "unknown", "model": "unknown"}, {"vendor": None, "model": None},
                   {"vendor": "Moxa", "model": None}):
        assert match_asset(nobody, threats) == []


# P6-T7: a missing database is an error, and no file is created
def test_missing_database_is_not_created(tmp_path):
    with pytest.raises(sqlite3.OperationalError):
        correlate(tmp_path / "none.db", tmp_path / "none2.db")
    assert not list(tmp_path.iterdir())



# ---- Chunk 3: firmware versions and one finding per CVE ----
from match import in_range, match_basis, findings_for  # noqa: E402

RTU500_RANGE = "vers:RTU500_series_CMU_Firmware/>=13.7.1|<=13.7.8"


# P6-T8: firmware against a range, compared as numbers, with every bound checked
@pytest.mark.parametrize("firmware, versions, inside", [
    ("V2.4", "<= 2.4", True), ("V2.5", "<= 2.4", False), ("V2.4", "< 2.4", False),
    ("FW9", "< FW10", True), ("2.10", "<= 2.9", False), ("2.4", "<= 2.4.0", True),
    ("13.7.5", RTU500_RANGE, True), ("13.7.9", RTU500_RANGE, False), ("13.7.0", RTU500_RANGE, False),
    ("V4.0.8", "<V4.0.9", True)])
def test_in_range(firmware, versions, inside):
    assert in_range(firmware, versions) is inside


# P6-T9: range text the parser does not understand gives None, never an error
@pytest.mark.parametrize("versions", ["unknown", "<=5.29.x", "< 7.0.16, < 8.0.5", "*", ""])
def test_range_not_understood(versions):
    assert in_range("V2.4", versions) is None


# P6-T10: the basis for one row; a firmware outside the range gives None (not affected)
@pytest.mark.parametrize("firmware, versions, basis", [
    ("V2.4", "<= 2.4", "version in range"), ("V2.5", "<= 2.4", None),
    ("V2.4", "*", "all versions"), (None, "vers:all/*", "all versions"),
    (None, "< 1.6.2.0", "model only"), ("unknown", "<= 2.4", "model only"), ("V2.4", "unknown", "model only")])
def test_match_basis(firmware, versions, basis):
    assert match_basis(firmware, versions) == basis


# P6-T11: one finding per CVE with the strongest basis and every product that matched;
# a row dropped by version does not hide another row of the same CVE; two devices get one finding each
def test_findings_for():
    threats = [{"vendor": "Moxa", "product": "iologik e1212", "versions": "<= 2.3", "cve": "X"},
               {"vendor": "Moxa", "product": "iologik e1212 v2", "versions": "<= 2.4", "cve": "X"},
               {"vendor": "Moxa", "product": "iologik e1212", "versions": "*", "cve": "Y"},
               {"vendor": "Moxa", "product": "iologik e1212", "versions": "<= 2.5", "cve": "Y"},
               {"vendor": "Moxa", "product": "iologik e1212", "versions": "<= 2.3", "cve": "Z"}]
    v24 = {"vendor": "Moxa", "model": "ioLogik E1212", "firmware": "V2.4"}
    assert [(f["cve"], f["basis"], f["products"]) for f in findings_for(v24, threats)] == [
        ("X", "version in range", ["iologik e1212 v2"]), ("Y", "version in range", ["iologik e1212"])]
    no_fw = {"vendor": "Moxa", "model": "ioLogik E1212", "firmware": None}
    assert [(f["cve"], f["basis"]) for f in findings_for(no_fw, threats)] == [
        ("X", "model only"), ("Y", "all versions"), ("Z", "model only")]
    assert len(findings_for(v24, threats)) + len(findings_for(dict(v24), threats)) == 4


# ---- Chunk 4: risk score and ranking ----
from report import risk, severity, ranked_findings, device_summary  # noqa: E402

INVENTORY = ROOT / "data" / "inventory.db"
THREATS = ROOT / "data" / "threats.db"


# P6-T12: risk is CVSS x exploitability with two decimals; no exploitability gives no risk
@pytest.mark.parametrize("cvss, exploitability, expected", [
    (7.5, 3.9, 29.25), (8.8, 2.8, 24.64), (0.0, 1.6, 0.0), (8.6, None, None)])
def test_risk(cvss, exploitability, expected):
    assert risk(cvss, exploitability) == expected


# P6-T13: the CVSS v3.1 severity bands, checked at every edge
@pytest.mark.parametrize("cvss, word", [
    (0.0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
    (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical")])
def test_severity(cvss, word):
    assert severity(cvss) == word


# P6-T14: rank order. Equal risk goes by CVSS, then basis, CVE and device; CVSS 0.0 is below every other scored
# finding; findings with no exploitability come last, by CVSS. A device with no findings is listed last with 0
def test_rank_order():
    def finding(cve, cvss, exploitability, basis="model only"):
        return {"cve": cve, "cvss": cvss, "exploitability": exploitability, "basis": basis}
    results = {"a": [finding("B", 7.5, 3.9, "version in range"), finding("A", 7.5, 3.9), finding("S", 9.0, 1.0),
                     finding("X", 0.0, 1.6), finding("Y", 9.8, None)],
               "b": [finding("B", 7.5, 3.9, "version in range"), finding("T", 4.5, 2.0), finding("Z", 6.0, None)],
               "c": []}
    ranked = ranked_findings(results)
    assert [(f["asset_id"], f["cve"]) for f in ranked] == [
        ("a", "B"), ("b", "B"), ("a", "A"), ("a", "S"), ("b", "T"), ("a", "X"), ("a", "Y"), ("b", "Z")]
    assert [(s["asset_id"], s["top_risk"], s["findings"], s["top_cve"]) for s in device_summary(ranked, list(results))] == [
        ("a", 29.25, 5, "B"), ("b", 29.25, 3, "B"), ("c", None, 0, None)]


# P6-T15: the real lab data (needs data/inventory.db and data/threats.db; skipped when they are missing).
# A new ingest that adds CVEs for a lab product will change these numbers: update them then
@pytest.mark.skipif(not (INVENTORY.exists() and THREATS.exists()), reason="lab databases not present")
def test_real_lab_ranking():
    results = correlate(INVENTORY, THREATS)
    ranked = ranked_findings(results)
    assert len(ranked) == 27
    assert (ranked[0]["asset_id"], ranked[0]["cve"], ranked[0]["risk"]) == ("127.0.0.12:5020/1", "CVE-2020-12516", 29.25)
    assert [s["asset_id"] for s in device_summary(ranked, list(results))] == [
        "127.0.0.22:20000/3", "127.0.0.12:5020/1", "127.0.0.11:5020/1", "127.0.0.14:5020/1", "127.0.0.13:5020/1",
        "127.0.0.15:5020/1", "127.0.0.20:20000/1", "127.0.0.21:20000/2", "127.0.0.23:20000/4",
        "127.0.0.1", "127.0.0.10:5020/1"]



# ---- Chunk 5: the report and its export ----
sys.path.insert(0, str(ROOT / "threat_intel"))

import csv  # noqa: E402
import json  # noqa: E402

from inventory import open_inventory, save_asset  # noqa: E402
from threat_db import open_threats, save_threats  # noqa: E402
from report import build_report, export_report_json, export_findings_csv, FINDING_COLUMNS  # noqa: E402


# Builds a small inventory and threat table in a test folder; returns their paths
def small_databases(folder, assets, threats):
    inventory, threat_db = open_inventory(folder / "inventory.db"), open_threats(folder / "threats.db")
    for asset in assets:
        save_asset(inventory, {"ip": asset["asset_id"].split(":")[0], "protocol": "modbus", "role": "PLC",
                               "purdue_level": 1, "firmware": None, "rule": None, "confidence": None,
                               "evidence": "test", "first_seen": 0.0, "last_seen": 0.0} | asset)
    inventory.commit()
    save_threats(threat_db, threats)
    inventory.close()
    threat_db.close()
    return folder / "inventory.db", folder / "threats.db"


# Writes both exports to the test folder and reads them back
def export_and_read(report, folder):
    export_report_json(report, folder / "report.json")
    export_findings_csv(report, folder / "findings.csv")
    with open(folder / "findings.csv", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        rows = list(reader)
    return json.loads((folder / "report.json").read_text(encoding="utf-8")), reader.fieldnames, rows


# P6-T16: an empty inventory and an empty threat table give an empty report, and both exports still work
def test_empty_report(tmp_path):
    report = build_report(*small_databases(tmp_path, [], []))
    assert (report["meta"]["assets"], report["meta"]["threat_rows"], report["meta"]["findings"]) == (0, 0, 0)
    assert report["assets"] == [] and report["findings"] == []
    back, header, rows = export_and_read(report, tmp_path)
    assert back == report and header == FINDING_COLUMNS and rows == []


# P6-T17: a small lab. Two runs give the same findings; the exports read back the same; a device with no
# findings is listed with 0; the evidence sentence names the version test
def test_small_report(tmp_path):
    assets = [{"asset_id": "10.0.1.10:502/1", "vendor": "Moxa", "model": "ioLogik E1212", "firmware": "V2.4",
               "role": "remote I/O", "rule": "FP1", "confidence": "high"},
              {"asset_id": "10.0.1.11:502/1", "vendor": "unknown", "model": "unknown"}]
    threats = [{"cve": "CVE-1", "vendor": "Moxa", "product": "iologik e1212", "versions": "<= 2.4", "cvss": 8.1,
                "exploitability": 2.2, "source": "NVD"},
               {"cve": "CVE-2", "vendor": "Moxa", "product": "iologik e1212", "versions": "<= 2.3", "cvss": 9.8,
                "exploitability": 3.9, "source": "NVD"}]
    paths = small_databases(tmp_path, assets, threats)
    first, second = build_report(*paths), build_report(*paths)
    assert first["findings"] == second["findings"] and first["assets"] == second["assets"]
    assert [(f["rank"], f["cve"], f["risk"], f["match_basis"]) for f in first["findings"]] == [
        (1, "CVE-1", 17.82, "version in range")]
    assert "firmware V2.4 is inside '<= 2.4'" in first["findings"][0]["evidence"]
    assert [(a["asset_id"], a["findings"]) for a in first["assets"]] == [("10.0.1.10:502/1", 1), ("10.0.1.11:502/1", 0)]
    back, header, rows = export_and_read(first, tmp_path)
    assert back == first and header == FINDING_COLUMNS
    assert [(r["rank"], r["cve"], r["risk"], r["firmware"]) for r in rows] == [("1", "CVE-1", "17.82", "V2.4")]


# P6-T18: the real lab report exports 27 findings and reads back unchanged (skipped without the lab databases)
@pytest.mark.skipif(not (INVENTORY.exists() and THREATS.exists()), reason="lab databases not present")
def test_real_lab_export(tmp_path):
    report = build_report(INVENTORY, THREATS)
    back, header, rows = export_and_read(report, tmp_path)
    assert back == report and len(rows) == 27 == report["meta"]["findings"]
    assert (report["meta"]["assets"], len(report["assets"])) == (11, 11)


# ---- Chunk 6: AR1, single point of failure ----
from match import read_rows  # noqa: E402
from advisory import ar1_single_point  # noqa: E402


# Assets and links for the rule tests: only the fields the rules read
def asset(asset_id, role):
    return {"asset_id": asset_id, "role": role}


def link(source, destination):
    return {"source": source, "destination": destination}


HMI_AND_TWO_PLCS = [asset("h", "HMI"), asset("p", "PLC"), asset("q", "PLC")]


# P6-T19: AR1 fires on a role held by one asset only; high when 2 or more assets are linked to it, else medium
@pytest.mark.parametrize("assets, links, expected", [
    ([], [], []),
    ([asset("x", "PLC")], [], [(["x"], "medium")]),
    ([asset("a", "PLC"), asset("b", "PLC")], [link("a", "b")], []),
    (HMI_AND_TWO_PLCS, [link("h", "p"), link("h", "q")], [(["h"], "high")]),
    (HMI_AND_TWO_PLCS, [link("h", "p")], [(["h"], "medium")])])
def test_ar1(assets, links, expected):
    assert [(f["assets"], f["severity"]) for f in ar1_single_point(assets, links)] == expected


# P6-T20: a flag has the six fields; the same inventory in another order gives identical flags
def test_ar1_flag_shape_and_order():
    links = [link("h", "p"), link("h", "q")]
    flags = ar1_single_point(HMI_AND_TWO_PLCS, links)
    assert list(flags[0]) == ["rule_id", "title", "severity", "assets", "evidence", "recommendation"]
    assert flags[0]["rule_id"] == "AR1" and "Only one HMI" in flags[0]["recommendation"]
    assert ar1_single_point(list(reversed(HMI_AND_TWO_PLCS)), list(reversed(links))) == flags


# P6-T21: the real lab gives exactly one AR1 flag, the HMI (skipped without the lab databases)
@pytest.mark.skipif(not INVENTORY.exists(), reason="lab inventory not present")
def test_real_lab_ar1():
    assets = read_rows(INVENTORY, "SELECT * FROM assets")
    links = read_rows(INVENTORY, "SELECT * FROM communications")
    assert [(f["assets"], f["severity"], f["evidence"]) for f in ar1_single_point(assets, links)] == [
        (["127.0.0.1"], "high", "only HMI: 1 of 11 assets; 10 assets linked to it")]



# ---- Chunk 7: AR2, vendor or model concentration ----
from advisory import ar2_concentration  # noqa: E402


def device(asset_id, vendor, model="X1"):
    return {"asset_id": asset_id, "vendor": vendor, "model": model}


MOXA_A, MOXA_B = device("m1", "Moxa", "ioLogik E1212"), device("m2", "Moxa", "ioLogik E1242")
WAGO, M221, REF615 = device("w1", "WAGO", "750-352"), device("s1", "Schneider Electric"), device("a1", "ABB")
UNKNOWN = [device("u1", "unknown", "unknown"), device("u2", "unknown", "unknown"), device("h1", None, None)]


# P6-T22: AR2 fires at 50% of the identified devices and not below; fewer than 4 identified devices is silent
# whatever the share; unknown devices are left out of the total; 75% is high and the model is checked too
@pytest.mark.parametrize("assets, expected", [
    ([MOXA_A, MOXA_B, WAGO, M221], [("Concentration on one vendor", ["m1", "m2"], "medium")]),
    ([MOXA_A, MOXA_B, WAGO, M221, REF615], []),
    ([MOXA_A, MOXA_A | {"asset_id": "m3"}, MOXA_A | {"asset_id": "m4"}], []),
    ([MOXA_A, MOXA_B, WAGO, M221] + UNKNOWN, [("Concentration on one vendor", ["m1", "m2"], "medium")]),
    ([MOXA_A, MOXA_A | {"asset_id": "m3"}, MOXA_A | {"asset_id": "m4"}, WAGO],
     [("Concentration on one vendor", ["m1", "m3", "m4"], "high"),
      ("Concentration on one model", ["m1", "m3", "m4"], "high")])])
def test_ar2(assets, expected):
    assert [(f["title"], f["assets"], f["severity"]) for f in ar2_concentration(assets)] == expected


# P6-T23: the evidence gives the share and how many devices were left out; the threshold comes from the settings
def test_ar2_evidence_and_settings():
    flags = ar2_concentration([MOXA_A, MOXA_B, WAGO, M221] + UNKNOWN)
    assert flags[0]["evidence"] == "Moxa: 2 of 4 identified devices (50%); 3 assets with no known vendor left out"
    assert ar2_concentration([MOXA_A, MOXA_B, WAGO, M221], {"ar2_share": 0.6, "ar2_min_devices": 4}) == []


# P6-T24: the real lab is silent at 50% (largest share 2 of 9); at 20% Moxa, Schneider and ABB fire, and the two
# repeated models (M221, REF615) too (skipped without the lab databases)
@pytest.mark.skipif(not INVENTORY.exists(), reason="lab inventory not present")
def test_real_lab_ar2():
    assets = read_rows(INVENTORY, "SELECT * FROM assets")
    assert ar2_concentration(assets) == []
    low = ar2_concentration(assets, {"ar2_share": 0.20, "ar2_min_devices": 4})
    assert [f["evidence"].split(":")[0] for f in low] == [
        "ABB", "Moxa", "Schneider Electric", "ABB Relion REF615", "Schneider Electric Modicon M221"]


# ---- Chunk 8: AR5, unauthenticated protocol exposure ----
from advisory import ar5_exposure  # noqa: E402


def node(asset_id, protocol, level):
    return {"asset_id": asset_id, "protocol": protocol, "purdue_level": level}


PLC, HMI, ENG, CORP = node("plc", "modbus", 1), node("hmi", "modbus", 2), node("eng", "modbus", 2), node("pc", "modbus", 3)


# P6-T25: AR5 fires when more than 1 host reaches a Modbus or DNP3 device, not with 1; the same host counts once;
# a protocol not in the list is silent; a Level 3 host or a host with no known level makes it high
@pytest.mark.parametrize("assets, links, expected", [
    ([PLC, HMI], [link("hmi", "plc")], []),
    ([PLC, HMI], [link("hmi", "plc"), link("hmi", "plc")], []),
    ([PLC, HMI, ENG], [link("hmi", "plc"), link("eng", "plc")], [("Unauthenticated modbus exposure", ["plc"], "medium")]),
    ([PLC, HMI, CORP], [link("hmi", "plc"), link("pc", "plc")], [("Unauthenticated modbus exposure", ["plc"], "high")]),
    ([PLC, HMI], [link("hmi", "plc"), link("10.9.9.9", "plc")], [("Unauthenticated modbus exposure", ["plc"], "high")]),
    ([node("plc", "s7", 1), HMI, ENG], [link("hmi", "plc"), link("eng", "plc")], [])])
def test_ar5(assets, links, expected):
    assert [(f["title"], f["assets"], f["severity"]) for f in ar5_exposure(assets, links)] == expected


# P6-T26: the evidence lists each device's hosts; the peer limit comes from the settings
def test_ar5_evidence_and_settings():
    links = [link("hmi", "plc"), link("eng", "plc")]
    assert ar5_exposure([PLC, HMI, ENG], links)[0]["evidence"] == "plc reached by eng, hmi"
    assert ar5_exposure([PLC, HMI, ENG], links, {"ar5_peers": 2, "ar5_protocols": ["modbus", "dnp3"]}) == []


# P6-T27: the real lab is silent (each device has 1 host); with a limit of 0 it flags all 6 Modbus and all
# 4 DNP3 devices, medium, because the one host is Level 2 (skipped without the lab databases)
@pytest.mark.skipif(not INVENTORY.exists(), reason="lab inventory not present")
def test_real_lab_ar5():
    assets = read_rows(INVENTORY, "SELECT * FROM assets")
    links = read_rows(INVENTORY, "SELECT * FROM communications")
    assert ar5_exposure(assets, links) == []
    low = ar5_exposure(assets, links, {"ar5_peers": 0, "ar5_protocols": ["modbus", "dnp3"]})
    assert [(f["title"], len(f["assets"]), f["severity"]) for f in low] == [
        ("Unauthenticated modbus exposure", 6, "medium"), ("Unauthenticated dnp3 exposure", 4, "medium")]


# ---- Chunk 9: AR3, vulnerable-device clustering ----
from advisory import ar3_cluster  # noqa: E402


def hit(asset_id, cve, cvss, basis="model only"):
    return {"asset_id": asset_id, "cve": cve, "cvss": cvss, "basis": basis}


THREE_HIGH = [hit("a", "C1", 8.1, "version in range"), hit("b", "C2", 7.5), hit("c", "C3", 7.0)]


# P6-T28: AR3 fires when 3 devices have a CVE at 7.0 or more, not 2; 6.9 does not count; a device with two such
# CVEs counts once; any CVE at 9.0 or more makes it critical
@pytest.mark.parametrize("findings, expected", [
    (THREE_HIGH, [(["a", "b", "c"], "high")]),
    (THREE_HIGH[:2], []),
    (THREE_HIGH[:2] + [hit("c", "C3", 6.9)], []),
    (THREE_HIGH[:2] + [hit("a", "C4", 7.2)], []),
    (THREE_HIGH + [hit("d", "C5", 9.8)], [(["a", "b", "c", "d"], "critical")])])
def test_ar3(findings, expected):
    assert [(f["assets"], f["severity"]) for f in ar3_cluster(findings)] == expected


# P6-T29: the evidence lists each device's top CVE in rank order and the confirmed / model-only split;
# the thresholds come from the settings
def test_ar3_evidence_and_settings():
    assert ar3_cluster(THREE_HIGH)[0]["evidence"] == (
        "a C1 CVSS 8.1 (version in range); b C2 CVSS 7.5 (model only); c C3 CVSS 7.0 (model only); "
        "1 confirmed by version, 2 by model only")
    assert ar3_cluster(THREE_HIGH, {"ar3_cvss": 7.5, "ar3_devices": 3}) == []
    assert ar3_cluster(THREE_HIGH[:2], {"ar3_cvss": 7.0, "ar3_devices": 2}) != []


# P6-T30: the real lab gives one AR3 flag: 6 devices, high, 3 confirmed by version and 3 by model only
# (skipped without the lab databases)
@pytest.mark.skipif(not (INVENTORY.exists() and THREATS.exists()), reason="lab databases not present")
def test_real_lab_ar3():
    flags = ar3_cluster(ranked_findings(correlate(INVENTORY, THREATS)))
    assert [(f["assets"], f["severity"]) for f in flags] == [(
        ["127.0.0.11:5020/1", "127.0.0.12:5020/1", "127.0.0.13:5020/1", "127.0.0.14:5020/1", "127.0.0.15:5020/1",
         "127.0.0.22:20000/3"], "high")]
    assert flags[0]["evidence"].endswith("3 confirmed by version, 3 by model only")


# ---- Chunk 10: AR4, missing segmentation ----
from advisory import ar4_segmentation  # noqa: E402

# The EVE-NG lab's subnets (PRD Decisions, 13 Nov): corporate, supervisory, control
EVE_ZONES = {"zones": {"10.0.3.0/24": 3, "10.0.2.0/24": 2, "10.0.1.0/24": 1}}


def host(asset_id, level=None):
    return {"asset_id": asset_id, "ip": asset_id.split(":")[0], "purdue_level": level}


def wire(source, destination, protocol="modbus"):
    return {"source": source, "destination": destination, "protocol": protocol}


EVE = [host("10.0.3.10", 2), host("10.0.2.10", 2), host("10.0.1.10:502/1", 1), host("192.168.9.9", 2)]


# P6-T31: with the EVE-NG zones, Level 3 to Level 1 fires and Level 2 to Level 1 doesn't; an address in no zone
# to Level 1 fires; with no zones the inventory's levels are used, so the loopback lab stays silent
@pytest.mark.parametrize("links, settings, expected", [
    ([wire("10.0.3.10", "10.0.1.10:502/1")], EVE_ZONES, [["10.0.1.10:502/1", "10.0.3.10"]]),
    ([wire("10.0.2.10", "10.0.1.10:502/1")], EVE_ZONES, []),
    ([wire("192.168.9.9", "10.0.1.10:502/1")], EVE_ZONES, [["10.0.1.10:502/1", "192.168.9.9"]]),
    ([wire("10.0.3.10", "10.0.1.10:502/1")], {"zones": {}}, []),
    ([wire("10.0.3.10", "10.0.2.10")], EVE_ZONES, [])])
def test_ar4(links, settings, expected):
    assert [f["assets"] for f in ar4_segmentation(EVE, links, settings)] == expected


# P6-T32: the evidence names both ends, their levels and the protocol; the inventory's own levels count when
# no zones are set (Level 3 in the inventory fires too)
def test_ar4_evidence():
    flags = ar4_segmentation(EVE, [wire("192.168.9.9", "10.0.1.10:502/1", "dnp3")], EVE_ZONES)
    assert (flags[0]["severity"], flags[0]["evidence"]) == (
        "high", "192.168.9.9 (unclassified) talks directly to 10.0.1.10:502/1 (Level 1) over dnp3")
    inventory_l3 = [host("10.0.3.10", 3), host("10.0.1.10:502/1", 1)]
    assert len(ar4_segmentation(inventory_l3, [wire("10.0.3.10", "10.0.1.10:502/1")], {"zones": {}})) == 1


# P6-T33: the real lab is silent with no zones; if the HMI's address were a Level 3 zone, all 10 of its links
# would be flagged (skipped without the lab databases)
@pytest.mark.skipif(not INVENTORY.exists(), reason="lab inventory not present")
def test_real_lab_ar4():
    assets = read_rows(INVENTORY, "SELECT * FROM assets")
    links = read_rows(INVENTORY, "SELECT * FROM communications")
    assert ar4_segmentation(assets, links) == []
    hmi_as_level3 = {"zones": {"127.0.0.1/32": 3, "127.0.0.0/8": 1}}
    assert len(ar4_segmentation(assets, links, hmi_as_level3)) == 10


# P6-T38 (added 29 Nov, Phase 7 chunk 17): with a zones map, AR5 takes each host's level from it, as AR4 does. In
# the EVE-NG lab the inventory calls corp-pc Level 2, but its subnet is Level 3, so the flag is high, not medium
def test_ar5_uses_zones():
    assets = [host(asset_id, level) | {"protocol": "modbus"}
              for asset_id, level in (("10.0.1.10:502/1", 1), ("10.0.2.10", 2), ("10.0.3.10", 2))]
    links = [wire("10.0.2.10", "10.0.1.10:502/1"), wire("10.0.3.10", "10.0.1.10:502/1")]
    settings = {"ar5_peers": 1, "ar5_protocols": ["modbus", "dnp3"]}
    assert [f["severity"] for f in ar5_exposure(assets, links, settings)] == ["medium"]
    assert [f["severity"] for f in ar5_exposure(assets, links, settings | EVE_ZONES)] == ["high"]


# ---- Chunk 11: the flags in the report, and the hard rules ----
import ast  # noqa: E402

from advisory import SETTINGS, advise  # noqa: E402
from report import export_flags_csv, FLAG_COLUMNS  # noqa: E402


# P6-T34: advise() runs the rules in the PRD's order: AR1, AR2, AR5, AR3, AR4
def test_advise_runs_rules_in_prd_order():
    assets = [host("10.0.3.10", 3) | {"role": "HMI", "vendor": None, "model": None, "protocol": "modbus"}] + [
        host(f"10.0.1.{n}:502/1", 1) | {"role": "PLC", "vendor": "Moxa", "model": "ioLogik E1212",
                                        "protocol": "modbus"} for n in (10, 11, 12, 13)]
    links = [wire("10.0.3.10", f"10.0.1.{n}:502/1") for n in (10, 11, 12, 13)] + [wire("10.0.2.99", "10.0.1.10:502/1")]
    findings = [hit(f"10.0.1.{n}:502/1", "C1", 8.1) for n in (10, 11, 12, 13)]
    assert [f["rule_id"] for f in advise(assets, links, findings, SETTINGS | EVE_ZONES)] == [
        "AR1", "AR2", "AR2", "AR5", "AR3", "AR4", "AR4", "AR4", "AR4"]


# P6-T35: the report carries the flags and their count; run twice it gives identical flags; the flags CSV
# has one row per flag with the devices in one cell
def test_report_flags_and_export(tmp_path):
    assets = [{"asset_id": "10.0.1.10:502/1", "vendor": "Moxa", "model": "ioLogik E1212", "firmware": "V2.4",
               "role": "remote I/O", "rule": "FP1", "confidence": "high"}]
    paths = small_databases(tmp_path, assets, [])
    first, second = build_report(*paths), build_report(*paths)
    assert first["flags"] == second["flags"] and first["meta"]["flags"] == len(first["flags"]) == 1
    assert first["meta"]["settings"]["ar3_cvss"] == 7.0
    export_flags_csv(first, tmp_path / "flags.csv")
    with open(tmp_path / "flags.csv", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        rows = list(reader)
    assert reader.fieldnames == FLAG_COLUMNS
    assert [(r["rule_id"], r["assets"]) for r in rows] == [("AR1", "10.0.1.10:502/1")]


# P6-T36: the real lab report has exactly two flags, AR1 (the HMI) and AR3 (6 devices), the same on every run
# (skipped without the lab databases)
@pytest.mark.skipif(not (INVENTORY.exists() and THREATS.exists()), reason="lab databases not present")
def test_real_lab_flags():
    first, second = build_report(INVENTORY, THREATS), build_report(INVENTORY, THREATS)
    assert [(f["rule_id"], len(f["assets"]), f["severity"]) for f in first["flags"]] == [
        ("AR1", 1, "high"), ("AR3", 6, "high")]
    assert first["flags"] == second["flags"] and first["meta"]["flags"] == 2


# The modules a Python file imports, read from its source without running it
def imports_of(path):
    names = set()
    for item in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(item, ast.Import):
            names |= {alias.name.split(".")[0] for alias in item.names}
        elif isinstance(item, ast.ImportFrom) and item.module:
            names.add(item.module.split(".")[0])
    return names


# P6-T37: the hard rules. correlation/ uses only the standard library and its own files: no capture, network, ML or
# LLM library. Components 1 and 2 never import it
def test_correlation_stays_rule_based_and_separate():
    own = {path.stem for path in (ROOT / "correlation").glob("*.py")}
    allowed = own | {"re", "sqlite3", "pathlib", "csv", "json", "datetime", "collections", "ipaddress"}
    for path in (ROOT / "correlation").glob("*.py"):
        assert imports_of(path) <= allowed, (path.name, imports_of(path) - allowed)
    for folder in ("discovery", "threat_intel"):
        for path in (ROOT / folder).glob("*.py"):
            assert not imports_of(path) & own, path.name
