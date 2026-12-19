from device_profile import profiles_from_capture


# The values at start, start+1, ... in one table, or None if we did not see all of them
def words_at(profile, table, start, count):
    values = profile["values"].get(table, {})
    words = [values.get(address) for address in range(start, start + count)]
    return None if None in words else words


# Registers -> text: 2 letters per register (the reverse of ascii_words in plant_sim.py)
def text_at(profile, table, start, count):
    words = words_at(profile, table, start, count)
    if words is None:
        return None
    raw = b"".join(word.to_bytes(2, "big") for word in words)
    return raw.rstrip(b"\x00").decode("ascii", errors="replace")

# Real models, from CISA's and NVD's records. Any other name or number is not a match
MOXA_E1200 = {"E1210", "E1211", "E1212", "E1213", "E1214",
              "E1240", "E1241", "E1242", "E1260", "E1262"}
WAGO_750 = {331, 352, 829, 831, 852, 880, 881, 882, 885, 889}

# FP1: a Moxa ioLogik E1200 names itself in input registers 5000-5009 (modelName)
def rule_moxa_iologik(profile):
    name = text_at(profile, "input_registers", 5000, 10)
    if name not in MOXA_E1200:
        return None
    fw = words_at(profile, "input_registers", 5029, 2)
    firmware = f"V{fw[0] >> 8}.{fw[0] & 0xFF}" if fw else None   # 1st byte . 2nd byte
    return {"vendor": "Moxa", "model": f"ioLogik {name}", "firmware": firmware,
            "role": "remote I/O", "rule": "FP1", "confidence": "high",
            "evidence": f"input registers 5000-5009 spell '{name}' (Moxa modelName)"}


# FP2: a WAGO 750 coupler keeps series 750 at 0x2011 and its order number at 0x2012
def rule_wago_750(profile):
    for table in ("holding_registers", "input_registers"):   # FC03 and FC04 read the same map
        info = words_at(profile, table, 0x2010, 3)
        if info and info[1] == 750 and info[2] in WAGO_750:
            return {"vendor": "WAGO", "model": f"750-{info[2]}", "firmware": f"FW{info[0]}",
                    "role": "remote I/O", "rule": "FP2", "confidence": "high",
                    "evidence": f"{table} 0x2010-0x2012 = {info} (firmware, series, order number)"}
    return None


# FP3: a Modicon M221 answers FC02 with the same %M bits as FC01 (Schneider FAQ FA295250)
def rule_schneider_m221(profile):
    coils = profile["values"].get("coils", {})
    inputs = profile["values"].get("discrete_inputs", {})
    both = sorted(set(coils) & set(inputs))          # addresses read with both FC01 and FC02
    if not both or not any(coils[a] for a in both):  # need at least one bit ON
        return None
    if any(coils[a] != inputs[a] for a in both):
        return None
    return {"vendor": "Schneider Electric", "model": "Modicon M221", "firmware": None,
            "role": "PLC", "rule": "FP3", "confidence": "medium",
            "evidence": f"FC01 and FC02 gave the same bits at addresses {both}"}


# How many binary and analog inputs a DNP3 device reported (its point layout)
def point_layout(profile):
    return (len(profile["tables"].get("binary_inputs", [])),
            len(profile["tables"].get("analog_inputs", [])))


# FP4: Siemens SIMATIC RTU3031C as set up in our lab: 4 binary + 2 analog inputs
def rule_siemens_rtu3031c(profile):
    if profile["protocol"] != "dnp3" or point_layout(profile) != (4, 2):
        return None
    return {"vendor": "Siemens", "model": "SIMATIC RTU3031C", "firmware": None,
            "role": "RTU", "rule": "FP4", "confidence": "medium",
            "evidence": f"DNP3 address {profile['unit_id']}: 4 binary + 2 analog inputs (lab point list)"}


# FP5: ABB Relion REF615 as set up in our lab: 3 binary + 4 analog inputs, and analog 3 is a frequency
# inside the relay's range, 35-75 Hz sent x100 (ABB DNP3 point list, Table 116)
def rule_abb_ref615(profile):
    if profile["protocol"] != "dnp3" or point_layout(profile) != (3, 4):
        return None
    freq = profile["values"]["analog_inputs"].get(3)
    if freq is None or not 3500 <= freq <= 7500:
        return None
    return {"vendor": "ABB", "model": "Relion REF615", "firmware": None,
            "role": "protection relay", "rule": "FP5", "confidence": "medium",
            "evidence": f"DNP3 address {profile['unit_id']}: 3 binary + 4 analog inputs (lab point list), analog 3 = {freq / 100} Hz"}

# FP6: Hitachi Energy RTU500 as set up in our lab: 5 binary + 3 analog inputs.
# No public DNP3 profile or point list for the RTU500 was found, so the layout is our own lab choice
def rule_hitachi_rtu500(profile):
    if profile["protocol"] != "dnp3" or point_layout(profile) != (5, 3):
        return None
    return {"vendor": "Hitachi Energy", "model": "RTU500", "firmware": None,
            "role": "RTU", "rule": "FP6", "confidence": "medium",
            "evidence": f"DNP3 address {profile['unit_id']}: 5 binary + 3 analog inputs (lab point list, no public RTU500 DNP3 profile)"} 

# The rules in the order they are tried: identity registers first, behaviour, then DNP3 point layouts
RULES = [rule_moxa_iologik, rule_wago_750, rule_schneider_m221, rule_siemens_rtu3031c, rule_abb_ref615,
         rule_hitachi_rtu500] 

# Tries the rules in order; the first match wins.
# No match: vendor unknown, but a Modbus server is still treated as a PLC at Purdue Level 1
def fingerprint(profile):
    result = {"server": profile["server"], "unit_id": profile["unit_id"], "purdue_level": 1}
    for rule in RULES:
        match = rule(profile)
        if match:
            return result | match
    return result | {"vendor": "unknown", "model": "unknown", "firmware": None,
                     "role": "PLC", "rule": None, "confidence": "none",
                    "evidence": f"no rule matched; a {profile['protocol']} server is treated as a PLC"}


# Every client that polls a Modbus server is treated as an HMI at Purdue Level 2
def clients_of(profiles):
    polled = {}
    for profile in profiles.values():
        for ip in profile["clients"]:
            polled.setdefault(ip, []).append(profile["server"])
    return [{"ip": ip, "role": "HMI", "purdue_level": 2, "polls": servers}
            for ip, servers in polled.items()]


# Capture file -> (fingerprinted devices, HMIs)
def fingerprint_capture(path):
    profiles = profiles_from_capture(path)
    return [fingerprint(p) for p in profiles.values()], clients_of(profiles)

