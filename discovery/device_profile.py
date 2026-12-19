from dnp3_decoder import decode_messages
from modbus_decoder import rdpcap, modbus_payloads, decode_all, pair_messages

# Which Modbus table each function code reads
TABLE_NAMES = {
    1: "coils",
    2: "discrete_inputs",
    3: "holding_registers",
    4: "input_registers",
}


# Phase 3, step 1: turn the decoded pairs into one profile per device.
# A profile = everything we learned about a device just by listening.
def build_profiles(pairs):
    profiles = {}
    for pair in pairs:
        # One device = one server address + one unit ID
        key = (pair["server"], pair["unit_id"])
        if key not in profiles:
            profiles[key] = {
                "server": pair["server"],
                "unit_id": pair["unit_id"],
                "protocol": "modbus",
                "clients": {},               # who talks to this device, and how many pairs each
                "function_codes": set(),     # what they ask it for
                "tables": {},                # which addresses we saw in each table
                "values": {},                # the latest value at each address, per table
                "pairs": 0,                  # how many conversations we saw
                "exceptions": 0,             # how many requests it refused
                "first_seen": pair["time"],
                "last_seen": pair["time"],
            }
        profile = profiles[key]
        profile["pairs"] += 1
        profile["last_seen"] = pair["time"]
        # Keep the client's IP only: its port changes every run
        client = pair["client"].split(":")[0]
        profile["clients"][client] = profile["clients"].get(client, 0) + 1
        profile["function_codes"].add(pair["function_code"])
        if "exception_code" in pair:
            profile["exceptions"] += 1
            continue
        table = TABLE_NAMES.get(pair["function_code"])
        if table and "values" in pair:
            profile["tables"].setdefault(table, set()).update(pair["values"].keys())
            profile["values"].setdefault(table, {}).update(pair["values"])

    # Sets are good for collecting, sorted lists are easier to read and save
    for profile in profiles.values():
        profile["function_codes"] = sorted(profile["function_codes"])
        for table in profile["tables"]:
            profile["tables"][table] = sorted(profile["tables"][table])
    return profiles


# Read a saved capture and build the profiles in one go
def profiles_from_capture(path):
    pairs = pair_messages(decode_all(modbus_payloads(rdpcap(path))))
    return build_profiles(pairs)

# Which DNP3 object group holds which kind of point
DNP3_TABLES = {1: "binary_inputs", 30: "analog_inputs"}


# Phase 4: one profile per DNP3 outstation, in the same shape as the Modbus profiles.
# One device = server address + DNP3 address (DNP3's version of the unit ID).
def build_dnp3_profiles(messages):
    profiles = {}
    for msg in messages:
        if msg["direction"] == "request":                 # master -> device
            key = (msg["dst"], msg["dst_addr"])
        else:                                             # device -> master
            key = (msg["src"], msg["src_addr"])
        if key not in profiles:
            profiles[key] = {"server": key[0], "unit_id": key[1], "protocol": "dnp3",
                             "clients": {}, "function_codes": set(), "tables": {}, "values": {},
                             "pairs": 0, "exceptions": 0,
                             "first_seen": msg["time"], "last_seen": msg["time"]}
        profile = profiles[key]
        profile["last_seen"] = msg["time"]
        if msg["direction"] == "request":
            profile["pairs"] += 1                         # every request gets one response
            client = msg["src"].split(":")[0]             # the master's port changes every run
            profile["clients"][client] = profile["clients"].get(client, 0) + 1
            profile["function_codes"].add(msg["function_code"])
            continue
        if msg.get("iin", 0) & 0x0007:                    # IIN2 error bits: the device refused
            profile["exceptions"] += 1
        for obj in msg["objects"]:
            table = DNP3_TABLES.get(obj["group"])
            if table and "values" in obj:
                profile["tables"].setdefault(table, set()).update(obj["values"].keys())
                profile["values"].setdefault(table, {}).update(obj["values"])

    for profile in profiles.values():
        profile["function_codes"] = sorted(profile["function_codes"])
        for table in profile["tables"]:
            profile["tables"][table] = sorted(profile["tables"][table])
    return profiles


# Read a saved DNP3 capture and build the profiles in one go
def dnp3_profiles_from_capture(path):
    return build_dnp3_profiles(decode_messages(path))

