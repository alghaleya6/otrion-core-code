from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import sleep, strftime
import feedparser
import requests
import json 

CISA_FEED = "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"
CSAF_FILES = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"
# Advisories for the lab's devices. The Moxa one has no CSAF file, so NVD covers it in chunk 3. The Hitachi Energy
# RTU500's (icsa-26-293-05) was added on 4 Dec 2026 (Phase 8): it had dropped off CISA's newest-30 feed, so an update
# from the saved copies no longer read it
LAB_ADVISORIES = ["icsa-18-240-01", "icsa-20-308-01", "icsa-21-257-13", "icsa-26-293-05"]
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# The ICS filter: NVD CVEs with one of these words in their description
ICS_KEYWORDS = ["Modbus", "DNP3", "SCADA"]
# Lab CVEs with no usable CISA file: the four on the Moxa advisory page, and the ABB REF615's
LAB_CVES = ["CVE-2016-8350", "CVE-2016-8359", "CVE-2016-8372", "CVE-2016-8379", "CVE-2021-22283"]
CACHE = Path(__file__).resolve().parents[1] / "data" / "cache"


# Downloads a file and keeps a copy. If the download fails, returns the copy from last time. `agent` names the tool
# in the User-Agent header: some news sites refuse the default python-requests one (Phase 8 chunk 8)
def fetch(url, name, online=True, agent=None):
    copy = CACHE / name
    if online:
        try:
            response = requests.get(url, timeout=30, **({"headers": {"User-Agent": agent}} if agent else {}))
            response.raise_for_status()      # a 404 or 500 counts as a failure too
            if response.content.lstrip()[:15].lower().startswith((b"<!doctype html", b"<html")):
                raise requests.RequestException("a web page came back, not data")   # e.g. a wifi login page
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(response.content)
        except requests.RequestException as error:
            print(f"{type(error).__name__} for {url}: using the cached copy")
    return copy.read_bytes()

# The CISA feed -> one small dict per advisory
def read_feed(online=True):
    feed = feedparser.parse(fetch(CISA_FEED, "ics-advisories.xml", online))
    return [{"id": entry.link.rsplit("/", 1)[-1],
             "title": entry.title,
             "link": entry.link,
             "published": strftime("%Y-%m-%d", entry.published_parsed)} for entry in feed.entries]

# One advisory's CSAF file as Python data. The address comes from the ID: icsa-26-307-01 is in folder 2026
def read_csaf(advisory_id, online=True):
    year = "20" + advisory_id.split("-")[1]
    url = f"{CSAF_FILES}/{year}/{advisory_id}.json"
    return json.loads(fetch(url, f"csaf/{advisory_id}.json", online))

# One CSAF file -> one row per CVE and affected product
def csaf_rows(doc):
    info = doc["document"]
    # CISA's files go vendor -> product -> version. Another shape raises KeyError, counted as a failure in 2c
    products = {version["product"]["product_id"]: (vendor["name"], product["name"], version["name"])
                for vendor in doc["product_tree"]["branches"]
                for product in vendor["branches"]
                for version in product["branches"]}
    sector = next((note["text"] for note in info["notes"]
                   if note.get("title") == "Critical infrastructure sectors"), "unknown")
    rows = []
    for vuln in doc["vulnerabilities"]:
        summary = next((note["text"] for note in vuln["notes"] if note["category"] in ("summary", "description")), "")
        for score in vuln["scores"]:
            for product_id in score["products"]:
                vendor, product, versions = products[product_id]
                rows.append({"cve": vuln["cve"], "advisory": info["tracking"]["id"], "title": info["title"],
                             "published": info["tracking"]["initial_release_date"][:10],
                             "vendor": vendor, "product": product, "versions": versions,
                             "cvss": score["cvss_v3"]["baseScore"], "vector": score["cvss_v3"]["vectorString"],
                             "sector": sector, "description": summary, "source": "CISA"})
    return rows

# Every advisory we want -> all their rows, plus the IDs that failed
def read_advisories(online=True):
    rows, failed = [], []
    # each advisory once, even when a lab advisory is also in the feed
    for advisory_id in dict.fromkeys([advisory["id"] for advisory in read_feed(online)] + LAB_ADVISORIES):
        try:
            rows += csaf_rows(read_csaf(advisory_id, online))
        except (FileNotFoundError, KeyError, ValueError) as error:
            print(f"skipped {advisory_id}: {type(error).__name__}")
            failed.append(advisory_id)
    return rows, failed

# One NVD search. Without a key NVD allows 5 requests in 30 seconds, so wait 7 seconds after a live one
def read_nvd(query, name, online=True):
    data = json.loads(fetch(f"{NVD_API}?{query}", f"nvd/{name}.json", online))
    if online:
        sleep(7)
    return [item["cve"] for item in data["vulnerabilities"]]


# The score to use for one CVE: CVSS 3 before 4, and a Primary source before a Secondary one
def nvd_score(cve):
    metrics = [metric for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
               for metric in cve["metrics"].get(key, [])]
    primary = [metric for metric in metrics if metric["type"] == "Primary"]
    return (primary + metrics)[0]["cvssData"] if metrics else {}

# One keyword's CVEs from the last 90 days (NVD allows 120 days at most, and needs both dates)
def nvd_search(keyword, online=True):
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=90)
    dates = f"pubStartDate={start:%Y-%m-%d}T00:00:00.000Z&pubEndDate={end:%Y-%m-%d}T23:59:59.000Z"
    return read_nvd(f"keywordSearch={keyword}&{dates}", f"keyword-{keyword}", online)

# The affected versions in one CPE match, as short text
def cpe_versions(match):
    if "versionEndIncluding" in match:
        return f"<= {match['versionEndIncluding']}"
    if "versionEndExcluding" in match:
        return f"< {match['versionEndExcluding']}"
    return match["criteria"].split(":")[5]      # '*' means any version


# One NVD CVE -> (vendor, product, versions) for each affected product
# A CPE name reads cpe:2.3:part:vendor:product:version..., and part h means hardware
def nvd_products(cve):
    found = set()
    for config in cve.get("configurations", []):
        matches = [match for node in config["nodes"] for match in node["cpeMatch"]]
        versions = ", ".join(cpe_versions(match) for match in matches if match["vulnerable"])
        for match in matches:
            part, vendor, product = match["criteria"].split(":")[2:5]
            if match["vulnerable"] or part == "h":      # firmware counts for the hardware it runs on
                found.add((vendor, product.removesuffix("_firmware"), versions))
    # Not analysed by NVD yet: use the names the CVE's publisher gave. Versions are not read here
    return found or {(item["vendor"], item["product"], "unknown")
                     for source in cve.get("affected", []) for item in source["affectedData"]}

# One NVD CVE -> rows in the same format as csaf_rows. NVD gives no advisory or sector
def nvd_rows(cve):
    score = nvd_score(cve)
    description = next((text["value"] for text in cve["descriptions"] if text["lang"] == "en"), "")
    return [{"cve": cve["id"], "advisory": None, "title": cve["id"], "published": cve["published"][:10],
             "vendor": vendor, "product": product, "versions": versions,
             "cvss": score.get("baseScore"), "vector": score.get("vectorString"),
             "sector": "unknown", "description": description, "source": "NVD"}
            for vendor, product, versions in sorted(nvd_products(cve))]


# Every NVD search we want -> all their rows, plus the searches that failed
def read_nvd_rows(online=True):
    found, failed = {}, []
    for name in ICS_KEYWORDS + LAB_CVES:
        try:
            cves = nvd_search(name, online) if name in ICS_KEYWORDS else read_nvd(f"cveId={name}", name, online)
            found |= {cve["id"]: nvd_rows(cve) for cve in cves}
        except (FileNotFoundError, KeyError, ValueError) as error:
            print(f"skipped {name}: {type(error).__name__}")
            failed.append(name)
    return [row for rows in found.values() for row in rows], failed

