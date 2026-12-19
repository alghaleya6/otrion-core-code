import ipaddress
from collections import Counter


# One architectural risk flag (design section 4). Device lists are sorted, so the same inventory always gives
# the same flag; there is no time in a flag
def flag(rule_id, title, severity, assets, evidence, recommendation):
    return {"rule_id": rule_id, "title": title, "severity": severity, "assets": sorted(assets),
            "evidence": evidence, "recommendation": recommendation}


# The assets linked to one asset, in either direction
def linked_to(asset_id, links):
    return {l["destination"] for l in links if l["source"] == asset_id} | \
           {l["source"] for l in links if l["destination"] == asset_id}


AR1_TEXT = ("Only one {role} was seen. Plan a standby or a tested manual fallback, "
            "and confirm a spare and a configuration backup exist.")


# AR1, single point of failure: a role held by exactly one asset. High when 2 or more assets depend on it
def ar1_single_point(assets, links):
    roles = Counter(a["role"] for a in assets)
    flags = []
    for a in sorted(assets, key=lambda a: a["asset_id"]):
        if roles[a["role"]] == 1:
            linked = len(linked_to(a["asset_id"], links))
            flags.append(flag("AR1", "Single point of failure", "high" if linked >= 2 else "medium", [a["asset_id"]],
                              f"only {a['role']}: 1 of {len(assets)} assets; {linked} assets linked to it",
                              AR1_TEXT.format(role=a["role"])))
    return flags



# Thresholds for the rules (design section 4). Change them here, not inside the rules
SETTINGS = {"ar2_share": 0.50, "ar2_min_devices": 4, "ar5_peers": 1, "ar5_protocols": ["modbus", "dnp3"],
            "ar3_cvss": 7.0, "ar3_devices": 3, "zones": {}}

AR2_TEXT = ("A large share of devices are from one vendor or model, so one flaw can affect all of them. "
            "Track that vendor's advisories as a priority and plan staged patching.")


# AR2, vendor or model concentration: one vendor (or one vendor and model) holds at least ar2_share of the
# identified devices, when at least ar2_min_devices are identified. High at 75% or more
def ar2_concentration(assets, settings=SETTINGS):
    known = [a for a in assets if a["vendor"] not in (None, "unknown")]
    if len(known) < settings["ar2_min_devices"]:
        return []
    flags = []
    for kind, name_of in (("vendor", lambda a: a["vendor"]), ("model", lambda a: f"{a['vendor']} {a['model']}")):
        counts = Counter(name_of(a) for a in known)
        for name in sorted(counts):
            share = counts[name] / len(known)
            if share >= settings["ar2_share"]:
                flags.append(flag("AR2", f"Concentration on one {kind}", "high" if share >= 0.75 else "medium",
                                  [a["asset_id"] for a in known if name_of(a) == name],
                                  f"{name}: {counts[name]} of {len(known)} identified devices ({share:.0%}); "
                                  f"{len(assets) - len(known)} assets with no known vendor left out", AR2_TEXT))
    return flags


AR5_TEXT = ("These devices accept commands with no authentication and are reached by several hosts. "
            "Limit which hosts can reach them (firewall or access list), and use DNP3 Secure Authentication "
            "where the device supports it.")


# AR5, unauthenticated protocol exposure: a device speaking a protocol with no authentication (Modbus, DNP3)
# that more than ar5_peers hosts talk to. One flag per protocol; high when any of those hosts is Level 3 or
# above, or has no known level. With a zones map the levels come from it, as for AR4 (added 29 Nov, Phase 7)
def ar5_exposure(assets, links, settings=SETTINGS):
    level = {a["asset_id"]: level_of(a.get("ip"), a["purdue_level"], settings.get("zones")) for a in assets}
    flags = []
    for protocol in settings["ar5_protocols"]:
        exposed = {}
        for a in sorted(assets, key=lambda a: a["asset_id"]):
            peers = sorted({l["source"] for l in links if l["destination"] == a["asset_id"]})
            if a["protocol"] == protocol and len(peers) > settings["ar5_peers"]:
                exposed[a["asset_id"]] = peers
        if exposed:
            far = any(level.get(p) is None or level[p] >= 3 for peers in exposed.values() for p in peers)
            flags.append(flag("AR5", f"Unauthenticated {protocol} exposure", "high" if far else "medium",
                              list(exposed), "; ".join(f"{d} reached by {', '.join(p)}" for d, p in exposed.items()),
                              AR5_TEXT))
    return flags


AR3_TEXT = ("Several devices carry high-severity vulnerabilities. Patch or isolate them as a group, starting with "
            "the highest risk score, and check the firmware of the devices matched by model only.")


# AR3, vulnerable-device clustering: at least ar3_devices devices each have a finding with CVSS ar3_cvss or more.
# One flag for the whole group; critical when any of those findings is 9.0 or more.
# Takes the ranked findings from report.py, so the first serious finding kept per device is its top one
def ar3_cluster(findings, settings=SETTINGS):
    serious = [f for f in findings if f["cvss"] >= settings["ar3_cvss"]]
    top = {}
    for f in serious:
        top.setdefault(f["asset_id"], f)
    if len(top) < settings["ar3_devices"]:
        return []
    confirmed = sum(f["basis"] != "model only" for f in top.values())
    evidence = "; ".join(f"{a} {f['cve']} CVSS {f['cvss']} ({f['basis']})" for a, f in top.items())
    return [flag("AR3", "Vulnerable devices cluster", "critical" if max(f["cvss"] for f in serious) >= 9.0 else "high",
                 list(top), f"{evidence}; {confirmed} confirmed by version, {len(top) - confirmed} by model only",
                 AR3_TEXT)]


AR4_TEXT = ("A host outside the control level talks directly to a field device. Route this traffic through the "
            "supervisory level or a DMZ, and block the direct path.")


# The Purdue level of one address. With a zones map: the level of the first zone that holds it, or None
# (unclassified). With no map: the level the inventory gave it
def level_of(ip, inventory_level, zones):
    if not zones:
        return inventory_level
    address = ipaddress.ip_address(ip)
    return next((level for subnet, level in zones.items() if address in ipaddress.ip_network(subnet)), None)


def level_name(level):
    return "unclassified" if level is None else f"Level {level}"


# AR4, missing segmentation: a link between two levels 2 or more apart, or from an unclassified host straight
# to Level 1. One flag per link, high
def ar4_segmentation(assets, links, settings=SETTINGS):
    by_id = {a["asset_id"]: a for a in assets}
    flags = []
    for l in sorted(links, key=lambda l: (l["source"], l["destination"])):
        source, target = (by_id.get(asset_id, {"ip": asset_id.split(":")[0], "purdue_level": None})
                          for asset_id in (l["source"], l["destination"]))
        a = level_of(source["ip"], source["purdue_level"], settings["zones"])
        b = level_of(target["ip"], target["purdue_level"], settings["zones"])
        if (a is None and b == 1) or (a is not None and b is not None and abs(a - b) >= 2):
            flags.append(flag("AR4", "Missing segmentation", "high", [l["source"], l["destination"]],
                              f"{l['source']} ({level_name(a)}) talks directly to {l['destination']} "
                              f"({level_name(b)}) over {l['protocol']}", AR4_TEXT))
    return flags


# All five rules, in the PRD's priority order (AR1, AR2, AR5, AR3, AR4). AR3 needs the ranked findings
def advise(assets, links, findings, settings=SETTINGS):
    return (ar1_single_point(assets, links) + ar2_concentration(assets, settings) + ar5_exposure(assets, links, settings)
            + ar3_cluster(findings, settings) + ar4_segmentation(assets, links, settings))
