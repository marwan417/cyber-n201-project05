# 🔴 Red Team Lab — Reverse & Bind Shell Techniques

**Course:** CYBER-N201 · **Project:** 05
**Institution:** Helwan National University

A live traffic-analysis dashboard for studying reverse/bind shell behaviour and
payload obfuscation across TCP, UDP/ICMP, DNS and HTTPS channels — all captured
inside an isolated lab network.

> ⚠️ **Educational use only.** Every artifact here runs **only** inside the
> isolated `seclab-net`. All data is synthetic and generated inside the lab —
> nothing touches real systems or real personal/organizational data.

---

## 📊 What's inside

A two-part live dashboard system:

1. **`live_capture.py`** — reads the captured `.pcap` files with `tshark` every
   3 seconds and writes `data.json`.
2. **`dashboard_live.html`** — a pure HTML/CSS/JS dashboard (no CDN, works fully
   offline) that polls `data.json` every 3 seconds and updates live.

---

## 📁 Repository structure

```
cyber-n201-project05/
├── 01_tcp/
│   ├── plain/           # TCP reverse/bind shell — plaintext captures
│   └── obfuscated/      # TCP — obfuscated (SecLabCodec)
├── 02_https/            # HTTPS channel captures
├── 03_dns/              # DNS tunneling captures
├── 04_udp_icmp/         # UDP / ICMP channel captures
├── notes/
│   └── capture_log.csv  # Capture metadata log
├── agent.py             # Shell agent (plain)
├── agent_b64.py         # Shell agent (base64 variant)
├── listener.py          # Listener (plain)
├── listener_b64.py      # Listener (base64 variant)
├── capture.sh           # Capture helper script
├── live_capture.py      # Reads pcaps → writes data.json (every 3s)
├── dashboard_live.html  # Live dashboard UI
└── data.json            # Auto-generated live data
```

---

## 🚀 How to run the live dashboard

You need **two terminals** on the attacker VM (`ubuntu1`).

**Terminal 1 — start the capture reader:**
```bash
cd ~/captures
python3 live_capture.py
```

**Terminal 2 — serve the dashboard:**
```bash
cd ~/captures
python3 -m http.server 8080
```

**Browser:**
```
http://localhost:8080/dashboard_live.html
```

When it's working you'll see a **🟢 LIVE** badge and the timestamp updating.

Press `Ctrl+C` in each terminal to stop.

---

## 📈 Captured data

| Channel           | Port  | Packets |
|-------------------|-------|---------|
| TCP — plain       | 4444  | 12      |
| TCP — obfuscated  | 4445  | 10      |
| UDP — plain       | 9999  | 16      |
| UDP — obfuscated  | 9999  | 18      |
| DNS — plain       | 53    | 406     |
| DNS — obfuscated  | 53    | 59      |
| HTTPS — plain     | 8443  | 183     |
| HTTPS — obfuscated| 443   | 351     |

---

## 🔐 Obfuscation — SecLabCodec

Packet structure used by the obfuscated channels:

```
[ IV (4B) ] + XOR( SHA-256-CTR keystream )[ Orig_Len (4B) + Data + Padding (4–16B) ]
```

- **Algorithm:** SHA-256 CTR keystream, XOR'd with the payload
- **IV proof:** same input → different ciphertext each run (verified)

---

## 🖧 Lab topology

| Host    | Role     | IP           |
|---------|----------|--------------|
| ubuntu1 | Attacker | 10.10.50.10  |
| ubuntu2 | Victim   | 10.10.50.20  |

Isolated network — no internet access from the VMs.
