import re
from time import strftime

import feedparser

from feeds import fetch

# OT security news for the Threat intelligence page (Phase 8 chunk 8, the threat intelligence and incident response
# teams' idea, built on 8 Dec 2026 at the student's request). Two feeds only carry OT news, so every story is kept.
# The other two are mostly IT news, so a story is kept only if its headline or summary names an OT word below
FEEDS = [("SecurityWeek ICS/OT", "https://www.securityweek.com/category/ics-ot/feed/", True),
         ("Industrial Cyber", "https://industrialcyber.co/feed/", True),
         ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", False),
         ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", False)]
AGENT = "OTRION-news/1.0"      # BleepingComputer and Industrial Cyber answer 403 to python-requests (7 Dec check)
# Whole words, any case, except OT and ICS in capitals only (so "hot" or "ics" in a word never match). Broad words
# such as "energy" or "manufacturer" are left out: on 7 Dec they kept an energy firm's customer data breach and a
# laptop story
OT_WORDS = re.compile(r"\b(OT|ICS)\b|(?i:\b(SCADA|PLCs?|HMIs?|Modbus|DNP3|industrial|operational technology|"
                      r"CODESYS|Siemens|Schneider Electric|Rockwell|Moxa|WAGO|Hitachi Energy|water utilit(y|ies)|"
                      r"critical infrastructure)\b)")


# A CVE ID as NVD and CISA write it, to show the CVEs a story names (the student's timeline design, 8 Dec)
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


# One feed -> its stories: headline, source, time in UTC, link and the CVEs its headline or summary names (no article
# text). A feed with no saved copy is skipped
def read_feed(source, url, ot_only, online):
    try:
        feed = feedparser.parse(fetch(url, f"news/{source.replace('/', '-')}.xml", online, AGENT))
    except FileNotFoundError:
        print(f"no news from {source}: no saved copy")
        return []
    stories = []
    for entry in feed.entries:
        text = entry.title + " " + entry.get("summary", "")
        if ot_only or OT_WORDS.search(text):
            stories.append({"title": entry.title, "source": source, "link": entry.link,
                            "published": strftime("%Y-%m-%dT%H:%M:%SZ",
                                                  entry.get("published_parsed") or entry.updated_parsed),
                            "cves": list(dict.fromkeys(CVE_ID.findall(text)))})
    return stories


# Every feed's stories, newest first, each link once. online=False reads the saved copies only
def read_news(online=False):
    stories = {story["link"]: story for source, url, ot_only in FEEDS
               for story in read_feed(source, url, ot_only, online)}
    return sorted(stories.values(), key=lambda story: story["published"], reverse=True)
