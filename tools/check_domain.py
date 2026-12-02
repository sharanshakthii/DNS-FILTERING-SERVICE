"""Ask the running DNS filter about a domain and show what every module said.

Sends a real DNS query to the proxy (127.0.0.1:5353), waits for the record to
reach the database, then prints the verdict, the risk score and one line per
module. Use it instead of nslookup: on Windows, nslookup cannot reliably reach
a DNS server on port 5353.

usage:
    python tools/check_domain.py paypa1.com
    python tools/check_domain.py wikipedia.org g00gle.com xkqjzvbwpltrmz.com
    python tools/check_domain.py --sample      # print 3 domains from a live phishing feed
"""
from __future__ import annotations

import json
import random
import socket
import sqlite3
import struct
import sys
import time
import urllib.request
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "data" / "prj112.sqlite3"
PROXY = ("127.0.0.1", 5353)
RCODES = {0: "NOERROR (normal answer)", 2: "SERVFAIL", 3: "NXDOMAIN (no such name)", 5: "REFUSED"}
SAMPLE_FEED = "https://malware-filter.gitlab.io/malware-filter/phishing-filter-hosts.txt"


def ask(name: str) -> tuple[str, int]:
    tid = random.randint(1, 65535)
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    packet += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    packet += struct.pack(">HH", 1, 1)                       # type A, class IN
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(10)
        s.sendto(packet, PROXY)
        reply = s.recv(4096)
    return RCODES.get(reply[3] & 15, str(reply[3] & 15)), struct.unpack(">H", reply[6:8])[0]


def note(module: str, status: str, f: dict) -> str:
    """One plain-language line from a module's stored evidence."""
    if status != "ok":
        return f.get("detail") or f.get("unavailable") or "could not assess"
    if module == "ti":
        return (f"listed on a threat feed ({f.get('feed') or f.get('matched') or 'match'})"
                if f.get("listed") else f"not on any feed ({f.get('indicators', 0):,} domains checked)")
    if module == "nrd":
        if f.get("warming_up"):
            days = f.get("warmup_remaining_s", 0) / 86400
            return f"resolver still warming up ({days:.1f} days left), so it does not judge yet"
        return f"first seen here {f.get('observed_age_s', 0) / 86400:.1f} days ago"
    if module == "typosquat":
        return (f"looks like '{f['matched_brand']}' ({f.get('reason', '')})"
                if f.get("matched_brand") else f.get("reason", "no brand resembles it"))
    if module == "dga":
        return f"machine-generated likelihood {f.get('dga_score', 0):.2f} ({f.get('verdict_hint', '')})"
    if module == "beaconing":
        return (f"{f.get('observations', '?')} queries, regularity {f.get('regularity', 0):.2f}"
                if "regularity" in f else f.get("note", "periodicity measured"))
    if module == "rdap":
        return f"registered {f.get('registered')} ({f.get('registration_age_days', 0):.0f} days ago)"
    return ""


def show(name: str) -> None:
    try:
        rcode, answers = ask(name)
    except OSError as e:
        print(f"\n{name}: the DNS filter did not answer ({e}). Is it running? Start it with start.ps1.")
        return
    time.sleep(1.5)                                          # the recorder writes in the background
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    row = db.execute("SELECT d.id, d.verdict, d.aggregate_score, d.engine FROM queries q "
                     "JOIN decisions d ON d.query_id = q.id WHERE q.qname IN (?, ?) "
                     "ORDER BY q.id DESC LIMIT 1", (name, name + ".")).fetchone()
    print(f"\n{name}")
    print(f"  DNS reply : {rcode}, {answers} answer(s)")
    if not row:
        print("  (not recorded yet; run the same command again)")
        return
    did, verdict, score, engine = row
    print(f"  Verdict   : {verdict}    risk {score:.2f}    (flag at 0.50, block at 0.80)")
    if engine == "allow-all":
        print("  WARNING   : the filter is running with NO modules. Stop it and start it with start.ps1.")
    for module, mscore, status, feats in db.execute(
            "SELECT module, score, status, features_json FROM evidence WHERE decision_id = ? "
            "ORDER BY module", (did,)):
        f = json.loads(feats or "{}")
        shown = f"{mscore:.2f}" if status == "ok" else "  - "
        print(f"    {module:10} {shown:>5}  {note(module, status, f)}")


def sample() -> None:
    print("Downloading a live phishing feed (a few seconds)...")
    text = urllib.request.urlopen(SAMPLE_FEED, timeout=20).read().decode("utf-8", "replace")
    names = [ln.split()[1] for ln in text.splitlines()
             if ln.startswith("0.0.0.0 ") and len(ln.split()) > 1]
    print("Three domains listed right now (do NOT open them in a browser):")
    for n in random.sample(names, 3):
        print("   ", n)


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print(__doc__)
    elif args == ["--sample"]:
        sample()
    else:
        for a in args:
            show(a.strip().rstrip("."))
