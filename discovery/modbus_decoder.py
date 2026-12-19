import struct
from scapy.all import rdpcap, sniff, IP, TCP, Raw

MODBUS_PORT = 5020   # our lab PLC's port (real Modbus uses 502)
MBAP_SIZE = 7        # the MBAP header is always 7 bytes
LOOPBACK = r"\Device\NPF_Loopback"   # Npcap loopback adapter = traffic inside this laptop
# The four "read" function codes our decoder understands
FUNCTION_NAMES = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
}


# Step 1: from a list of packets, keep only the ones carrying Modbus bytes.
def modbus_payloads(packets, port=MODBUS_PORT):
    found = []
    for pkt in packets:
        # Skip anything that isn't TCP over IP, or has no data inside
        # (handshakes and ACKs have no data)
        if IP not in pkt or TCP not in pkt or Raw not in pkt:
            continue
        # Keep traffic going TO the PLC port (requests) or FROM it (responses)
        if pkt[TCP].dport == port:
            direction = "request"
        elif pkt[TCP].sport == port:
            direction = "response"
        else:
            continue
        found.append({
            "time": float(pkt.time),
            "src": f"{pkt[IP].src}:{pkt[TCP].sport}",
            "dst": f"{pkt[IP].dst}:{pkt[TCP].dport}",
            "direction": direction,
            "payload": bytes(pkt[Raw].load),   # the raw Modbus bytes
        })
    return found 


# Step 2: read the 7-byte MBAP header at the start of a Modbus message.
def parse_mbap(data):
    # Too short to hold a header -> not a Modbus message
    if len(data) < MBAP_SIZE:
        return None
    # > = big-endian, H = 2-byte number, B = 1-byte number  (2+2+2+1 = 7)
    trans_id, proto_id, length, unit_id = struct.unpack(">HHHB", data[:MBAP_SIZE])
    # Modbus always uses protocol ID 0, anything else isn't Modbus
    if proto_id != 0:
        return None
    return {
        "trans_id": trans_id,   # links a response to its request
        "proto_id": proto_id,   # always 0 for Modbus
        "length": length,       # bytes that follow: unit ID + PDU
        "unit_id": unit_id,     # which device should answer
    }


# Step 3: read the PDU = function code + data (everything after the MBAP header).
def parse_pdu(pdu, direction):
    # Every PDU has at least 2 bytes (function code + something)
    if len(pdu) < 2:
        return None
    fc = pdu[0]                          # first byte = function code

    # Error reply: the PLC adds 0x80 (128) to the function code
    if fc >= 0x80:
        return {"function_code": fc - 0x80, "exception_code": pdu[1]}

    result = {"function_code": fc, "function": FUNCTION_NAMES.get(fc, "other")}
    if fc not in FUNCTION_NAMES:
        return result                    # not a read function: keep the FC only

    if direction == "request":
        # Request = start address (2 bytes) + how many to read (2 bytes)
        if len(pdu) < 5:
            return None
        result["start"], result["count"] = struct.unpack(">HH", pdu[1:5])
    else:
        # Response = byte count (1 byte) + the values
        byte_count = pdu[1]
        data = pdu[2:]
        if len(data) != byte_count:
            return None                  # data doesn't match its byte count
        if fc in (1, 2):
            # On/off values: 8 per byte, lowest bit first
            bits = []
            for byte in data:
                for i in range(8):
                    bits.append(bool((byte >> i) & 1))
            result["bits"] = bits
        else:
            # Numbers: 2 bytes each, big-endian
            if byte_count % 2 != 0:
                return None              # registers always come in pairs of bytes
            result["registers"] = list(struct.unpack(f">{byte_count // 2}H", data))
    return result


# Step 4: one TCP payload can hold several Modbus messages back to back
# cut them apart with the Length field, then decode each one.
def decode_payload(payload, direction):
    messages = []
    pos = 0                                    # where the next message starts
    while pos + MBAP_SIZE <= len(payload):
        header = parse_mbap(payload[pos:])
        if header is None:
            break                              # not Modbus: stop here
        end = pos + 6 + header["length"]       # 6 = trans ID + proto ID + length
        if end > len(payload):
            break                              # message is cut off: stop here
        pdu = parse_pdu(payload[pos + MBAP_SIZE:end], direction)
        if pdu is not None:
            messages.append(header | pdu)      # | joins the two dictionaries
        pos = end                              # jump to the next message
    return messages


# Decode every payload from step 1, and keep who sent it and when.
def decode_all(records):
    decoded = []
    for rec in records:
        for msg in decode_payload(rec["payload"], rec["direction"]):
            msg["time"] = rec["time"]
            msg["src"] = rec["src"]
            msg["dst"] = rec["dst"]
            msg["direction"] = rec["direction"]
            decoded.append(msg)
    return decoded

# Step 5: match each response to its request, then label each value with its address.
def pair_messages(decoded):
    waiting = {}                                   # requests still waiting for an answer
    pairs = []
    for msg in decoded:
        if msg["direction"] == "request":
            # Key = who asked + who was asked + question number
            waiting[(msg["src"], msg["dst"], msg["trans_id"])] = msg
            continue
        # A response travels the other way, so src and dst are swapped
        req = waiting.pop((msg["dst"], msg["src"], msg["trans_id"]), None)
        if req is None:
            continue                               # no matching request seen: skip
        pair = {
            "time": req["time"],
            "client": req["src"],                  # who asked (the HMI)
            "server": req["dst"],                  # who answered (the PLC)
            "unit_id": req["unit_id"],
            "function_code": req["function_code"],
            "function": req.get("function", "other"),
        }
        if "exception_code" in msg:
            pair["exception_code"] = msg["exception_code"]     # the device refused
        elif "start" in req:
            # The request has the addresses, the response has the values
            if "registers" in msg:
                values = msg["registers"]
            else:
                values = msg.get("bits", [])[:req["count"]]    # drop the padding bits
            pair["values"] = {}
            for i, value in enumerate(values):
                pair["values"][req["start"] + i] = value       # address -> value
        pairs.append(pair)
    return pairs


# Step 6: decode LIVE traffic. sniff() only listens, it never sends anything.
def live_capture(seconds=15, iface=LOOPBACK, port=MODBUS_PORT):
    print(f"Listening on {iface}, port {port}, for {seconds} s ...")
    packets = sniff(iface=iface, filter=f"tcp port {port}", timeout=seconds)
    print(f"Captured {len(packets)} packets")
    return pair_messages(decode_all(modbus_payloads(packets, port)))

