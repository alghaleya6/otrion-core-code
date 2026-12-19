import struct

from modbus_decoder import rdpcap, modbus_payloads

DNP3_PORT = 20000
HEADER_SIZE = 10   # 05 64 + length + control + destination + source + CRC

# Function codes seen in our lab (names as Wireshark shows them)
FUNCTIONS = {
    1: "Read",
    2: "Write",
    20: "Enable Spontaneous Messages",
    21: "Disable Spontaneous Messages",
    129: "Response",
    130: "Unsolicited Response",
}

# Objects whose values we read: (group, variation) -> bytes per point
SIZES = {
    (1, 2): 1,    # binary input with flags: 1 flag byte, state = bit 7
    (30, 1): 5,   # 32-bit analog input with flag: flag byte + 4-byte value
}

# DNP3's CRC-16 (polynomial 0x3D65, bit-reversed = 0xA6BC); detects damaged bytes
def crc16(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA6BC if crc & 1 else crc >> 1
    return ~crc & 0xFFFF


# Step 1: read one link-layer frame: a 10-byte header, then the data
# in blocks of up to 16 bytes, each block followed by its own 2-byte CRC.
def parse_frame(data):
    if len(data) < HEADER_SIZE or data[:2] != b"\x05\x64":
        return None                            # no start bytes: not DNP3
    # < = little-endian, B = 1 byte, H = 2 bytes
    length, control, dst_addr, src_addr, crc = struct.unpack("<BBHHH", data[2:HEADER_SIZE])
    if length < 5 or crc16(data[:8]) != crc:
        return None                            # header damaged
    user_data = b""
    pos = HEADER_SIZE
    for left in range(length - 5, 0, -16):     # length counts control + addresses (5) + data
        size = min(left, 16)
        block = data[pos:pos + size]
        crc = data[pos + size:pos + size + 2]
        if len(crc) < 2 or crc16(block) != int.from_bytes(crc, "little"):
            return None                        # block cut off or damaged
        user_data += block                     # keep the data, drop the CRC
        pos += size + 2
    return {"control": control, "dst_addr": dst_addr, "src_addr": src_addr, "user_data": user_data}

# Step 2: decode every DNP3 frame in a capture file
# (modbus_payloads keeps TCP data to/from a port, so it works for DNP3 too).
def decode_capture(path, port=DNP3_PORT):
    frames = []
    for rec in modbus_payloads(rdpcap(str(path)), port):
        frame = parse_frame(rec["payload"])    # ponytail: one frame per TCP payload (true in our capture)
        if frame is not None:
            frames.append(rec | frame)
    return frames

# Step 3: the transport byte, then the application header:
# control byte (sequence number), function code, and IIN in responses.
def parse_application(data):
    # ponytail: one-fragment messages only (FIR and FIN both set), true in our capture
    if len(data) < 3 or (data[0] & 0xC0) != 0xC0:
        return None
    fc = data[2]
    msg = {"seq": data[1] & 0x0F, "function_code": fc, "function": FUNCTIONS.get(fc, "other")}
    pos = 3
    if fc in (129, 130):                        # responses add 2 IIN bytes
        msg["iin"] = int.from_bytes(data[3:5], "big")
        pos = 5
    msg["objects"] = parse_objects(data[pos:], fc != 1)
    return msg

# Step 4: the objects: a 3-byte header (group, variation, qualifier),
# then a range of point indexes, then one value per point.
def parse_objects(data, has_values=True):
    objects = []
    pos = 0
    while pos + 3 <= len(data):
        group, variation, qualifier = data[pos:pos + 3]
        obj = {"group": group, "variation": variation}
        objects.append(obj)
        pos += 3
        if qualifier == 0x06:                   # no range = "all points" (in requests)
            continue
        if qualifier != 0x00 or pos + 2 > len(data):
            break                               # we only read 1-byte start/stop ranges
        start, stop = data[pos], data[pos + 1]
        obj["range"] = (start, stop)
        pos += 2
        if not has_values:                      # a Read only names points; no values follow
            continue
        size = SIZES.get((group, variation))
        if size is None or pos + size * (stop - start + 1) > len(data):
            break                               # unknown object or cut off: stop here
        obj["values"] = {}
        for index in range(start, stop + 1):
            point = data[pos:pos + size]
            if group == 1:
                obj["values"][index] = bool(point[0] & 0x80)              # state = bit 7
            else:
                obj["values"][index] = struct.unpack("<i", point[1:])[0]  # skip the flag byte
            pos += size
    return objects

# Step 5: decode every DNP3 message in a capture (link layer, then application layer).
def decode_messages(path, port=DNP3_PORT):
    messages = []
    for frame in decode_capture(path, port):
        app = parse_application(frame["user_data"])
        if app is not None:
            messages.append(frame | app)
    return messages

