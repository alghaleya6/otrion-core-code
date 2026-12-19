import re
import sqlite3
from pathlib import Path


# Reads every row of a query from a database that is opened read-only (it never creates or changes the file)
def read_rows(path, sql):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    rows = [dict(row) for row in db.execute(sql)]
    db.close()
    return rows


# The word that identifies a model: its last word, in lower case ("ioLogik E1212" -> "e1212")
def model_key(model):
    return model.split()[-1].lower()


# True if the key is in the product name as a whole word: no letter or digit right before or after it,
# so "e121" is not found in "iologik e1212" and "ref615" is not found in "ref615r"
def has_word(key, product):
    return re.search(r"(?<![a-z0-9])" + re.escape(key) + r"(?![a-z0-9])", product.lower()) is not None

# Version text -> numbers to compare: "V2.4" -> (2, 4), "FW10" -> (10,), "1.6.2.0" -> (1, 6, 2, 0)
def version_numbers(text):
    return tuple(int(n) for n in re.findall(r"\d+", text))

# One condition of a range: an operator (<, <=, >= or none for "equal") and a version, e.g. "<= 2.4", "< FW11", ">=13.7.1"
PART = re.compile(r"\s*(<=|>=|<|)\s*[A-Za-z]*\s*(\d+(?:\.\d+)*)\s*")


# Is the firmware inside the range? True or False; None when the range text is not understood
# ("*", "unknown", "5.29.x", a list with commas). Every part between "|" must hold
def in_range(firmware, versions):
    text = re.sub(r"^vers:[^/]+/", "", versions)
    have = version_numbers(firmware)
    for part in text.split("|"):
        found = PART.fullmatch(part)
        if not found:
            return None
        need = version_numbers(found.group(2))
        size = max(len(have), len(need))
        a = have + (0,) * (size - len(have))
        b = need + (0,) * (size - len(need))
        if not {"<": a < b, "<=": a <= b, ">=": a >= b, "": a == b}[found.group(1)]:
            return False
    return True

# The threat rows that fit one asset: same vendor, and the model's key is a whole word in the product name.
# An asset with no vendor or no model (an HMI, or a device that is unknown) never matches
def match_asset(asset, threats):
    if asset["vendor"] in (None, "unknown") or not asset["model"]:
        return []
    key = model_key(asset["model"])
    return [t for t in threats
            if t["vendor"].lower() == asset["vendor"].lower() and has_word(key, t["product"])]

# The three ways a row can apply to a device, strongest first
BASIS_ORDER = ["version in range", "all versions", "model only"]


# How one matched row applies to the device, or None when its firmware is outside the range (not affected)
def match_basis(firmware, versions):
    if re.sub(r"^vers:[^/]+/", "", versions).strip() == "*":
        return "all versions"
    if not firmware or not version_numbers(firmware):
        return "model only"
    answer = in_range(firmware, versions)
    if answer is None:
        return "model only"                      # range text not understood: never drop the CVE
    return "version in range" if answer else None


# One finding per CVE for a device: the matched rows grouped by CVE, keeping the strongest basis
# and every product name that matched
def findings_for(asset, threats):
    found = {}
    for t in match_asset(asset, threats):
        basis = match_basis(asset["firmware"], t["versions"])
        if basis is None:
            continue                             # firmware outside this range: not affected
        if t["cve"] not in found:
            found[t["cve"]] = t | {"basis": basis, "products": [], "ranges": []}
        best = found[t["cve"]]
        if BASIS_ORDER.index(basis) < BASIS_ORDER.index(best["basis"]):
            best = found[t["cve"]] = t | {"basis": basis, "products": best["products"], "ranges": best["ranges"]}
        if t["product"] not in best["products"]:
            best["products"].append(t["product"])
        if t["versions"] not in best["ranges"]:
            best["ranges"].append(t["versions"])
    return [found[cve] for cve in sorted(found)]

# Inventory x threat table -> {asset_id: matching threat rows}
def correlate(inventory_path, threats_path):
    assets = read_rows(inventory_path, "SELECT * FROM assets ORDER BY asset_id")
    threats = read_rows(threats_path, "SELECT * FROM threats")
    return {asset["asset_id"]: findings_for(asset, threats) for asset in assets}
