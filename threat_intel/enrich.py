import re


# CVSS 3 weights (specification, section 7.4). Privileges Required weighs more if the Scope changes
ATTACK_VECTOR = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
ATTACK_COMPLEXITY = {"L": 0.77, "H": 0.44}
USER_INTERACTION = {"N": 0.85, "R": 0.62}
PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
              "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


# How easy a flaw is to exploit, from its CVSS 3 vector: 8.22 x AV x AC x PR x UI (section 7.1).
# None for anything else, because CVSS 4 has no such formula
def exploitability(vector):
    if not vector or not vector.startswith("CVSS:3"):
        return None
    metric = dict(part.split(":") for part in vector.split("/"))
    return round(8.22 * ATTACK_VECTOR[metric["AV"]] * ATTACK_COMPLEXITY[metric["AC"]]
                 * PRIVILEGES[metric["S"]][metric["PR"]] * USER_INTERACTION[metric["UI"]], 1)

# Vendor names that differ between sources: lower case -> the name our inventory uses
VENDOR_NAMES = {"moxa": "Moxa", "abb": "ABB", "schneider electric software, llc": "Schneider Electric",
                "mitsubishi electric iconics digital solutions": "Mitsubishi Electric", "scada-lts": "Scada-LTS"}

# Purdue level from words in the product name, first match wins. The word lists are ours
PURDUE_RULES = [(3, r"historian"),
                (2, r"hmi|scada|wincc|genesis"),
                (1, r"s7-\d|\bet ?200|\brtu|\bplc\b|iologik|750-|modicon|relion|re[cdfrx]6\d\d")]


# The same company and product written the same way. CPE names use _ for spaces
def clean_names(row):
    return row | {"vendor": VENDOR_NAMES.get(row["vendor"].lower(), row["vendor"]),
                  "product": row["product"].replace("_", " ")}


# (level, why it was chosen). No rule matches: the level stays None, because nothing is guessed
def purdue_level(product):
    for level, words in PURDUE_RULES:
        match = re.search(words, product.lower())
        if match:
            return level, f"Purdue {level}: product name has '{match.group()}'"
    return None, "Purdue unknown: no rule matched"

# Protocol from words in the CVE's text, or the lab's five products, whose manuals name it.
# Only the two protocols this tool decodes
PROTOCOL_RULES = [("dnp3", r"dnp3|rtu3031c|ref615"),
                  ("modbus", r"modbus|iologik e12|750-352|m221")]


# (protocol, why it was chosen), or None if no rule matches
def protocol_tag(text):
    for protocol, words in PROTOCOL_RULES:
        match = re.search(words, text.lower())
        if match:
            return protocol, f"{protocol}: text has '{match.group()}'"
    return None, "protocol unknown: no rule matched"


# One row -> the same row with its OT context. Every value comes from a rule, and evidence says which
def enrich(row):
    row = clean_names(row)
    level, why_level = purdue_level(row["product"])
    protocol, why_protocol = protocol_tag(f"{row['product']} {row['description']}")
    return row | {"exploitability": exploitability(row["vector"]), "protocol": protocol,
                  "purdue_level": level, "evidence": f"{why_level}; {why_protocol}"}

