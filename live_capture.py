#!/usr/bin/env python3
"""
live_capture.py — reads existing pcap files + capture_log.csv
and writes data.json every 3 seconds for the live dashboard.
Run from: ~/captures/  with  python3 live_capture.py
"""
import json, os, time, subprocess, re
from datetime import datetime

BASE = os.path.expanduser("~/captures")
OUT  = os.path.join(BASE, "data.json")

PCAPS = {
    "TCP Plain":       "01_tcp/plain/tcp_plain_20261127-0051.pcap",
    "TCP Obfuscated":  "01_tcp/obfuscated/tcp_obfuscated_20261127-0100.pcap",
    "UDP Plain":       "04_udp_icmp/plain/icmp_plain_20261126-2251.pcap",
    "UDP Obfuscated":  "04_udp_icmp/obfuscated/",   # may be empty
    "DNS Plain":       "03_dns/plain/",
    "DNS Obfuscated":  "03_dns/obfuscated/",
    "HTTPS Plain":     "02_https/plain/",
    "HTTPS Obfuscated":"02_https/obfuscated/",
}

# Known packet counts from verified captures (fallback if tshark fails)
KNOWN = {
    "TCP Plain":       {"pkts": 12,  "port": 4444,  "proto": "TCP",   "variant": "plain"},
    "TCP Obfuscated":  {"pkts": 10,  "port": 4445,  "proto": "TCP",   "variant": "obfuscated"},
    "UDP Plain":       {"pkts": 16,  "port": 9999,  "proto": "UDP",   "variant": "plain"},
    "UDP Obfuscated":  {"pkts": 18,  "port": 9999,  "proto": "UDP",   "variant": "obfuscated"},
    "DNS Plain":       {"pkts": 406, "port": 53,    "proto": "DNS",   "variant": "plain"},
    "DNS Obfuscated":  {"pkts": 59,  "port": 53,    "proto": "DNS",   "variant": "obfuscated"},
    "HTTPS Plain":     {"pkts": 183, "port": 8443,  "proto": "HTTPS", "variant": "plain"},
    "HTTPS Obfuscated":{"pkts": 351, "port": 443,   "proto": "HTTPS", "variant": "obfuscated"},
}

def count_pcap(path):
    """Use tshark to count packets in a pcap file."""
    if not os.path.isfile(path):
        return None
    try:
        r = subprocess.run(
            ["tshark", "-r", path, "-T", "fields", "-e", "frame.number"],
            capture_output=True, text=True, timeout=5
        )
        lines = [l for l in r.stdout.strip().split("\n") if l.strip()]
        return len(lines)
    except Exception:
        return None

def find_pcap_in_dir(dirpath):
    """Return first .pcap/.pcapng file found in a directory."""
    if not os.path.isdir(dirpath):
        return None
    for f in sorted(os.listdir(dirpath)):
        if f.endswith((".pcap", ".pcapng")):
            return os.path.join(dirpath, f)
    return None

def read_csv():
    """Read capture_log.csv if present."""
    csv_path = os.path.join(BASE, "notes", "capture_log.csv")
    rows = []
    if not os.path.isfile(csv_path):
        return rows
    try:
        with open(csv_path) as f:
            lines = f.read().splitlines()
        if not lines:
            return rows
        headers = [h.strip() for h in lines[0].split(",")]
        for line in lines[1:]:
            vals = [v.strip() for v in line.split(",")]
            if len(vals) == len(headers):
                rows.append(dict(zip(headers, vals)))
    except Exception:
        pass
    return rows

def build_data():
    captures = []
    total_pkts = 0

    for name, rel in PCAPS.items():
        full = os.path.join(BASE, rel)
        known = KNOWN[name]

        # Try to get live count from pcap
        if os.path.isfile(full):
            live_count = count_pcap(full)
        elif os.path.isdir(full):
            f = find_pcap_in_dir(full)
            live_count = count_pcap(f) if f else None
            if f:
                full = f
        else:
            live_count = None

        pkts = live_count if live_count is not None else known["pkts"]
        total_pkts += pkts

        captures.append({
            "name":    name,
            "proto":   known["proto"],
            "variant": known["variant"],
            "port":    known["port"],
            "pkts":    pkts,
            "file":    os.path.basename(full) if os.path.isfile(full) else "—",
            "live":    live_count is not None,
        })

    csv_rows = read_csv()

    data = {
        "updated":    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total_pkts": total_pkts,
        "captures":   captures,
        "csv":        csv_rows[:50],   # max 50 rows
    }
    return data

def main():
    print(f"[live_capture] Writing to {OUT}")
    print("[live_capture] Press Ctrl+C to stop.\n")
    while True:
        try:
            d = build_data()
            with open(OUT, "w") as f:
                json.dump(d, f, indent=2)
            print(f"[{d['updated']}] total_pkts={d['total_pkts']}  captures={len(d['captures'])}")
        except Exception as e:
            print(f"[ERROR] {e}")
        time.sleep(3)

if __name__ == "__main__":
    main()
