#!/bin/bash
# Usage: ./capture.sh <technique> <variant> <interface> <seconds>
# Example: ./capture.sh tcp plain lo 30
TECH=$1; VAR=$2; IFACE=$3; SECS=$4
case $TECH in
  tcp) DIR=01_tcp ;; https) DIR=02_https ;;
  dns) DIR=03_dns ;; udp|icmp) DIR=04_udp_icmp ;;
  *) echo "technique must be: tcp https dns udp icmp"; exit 1 ;;
esac
TS=$(date +%Y%m%d-%H%M)
OUT=~/captures/$DIR/$VAR/${TECH}_${VAR}_${TS}.pcap
echo "[*] Capturing on $IFACE for $SECS seconds -> $OUT"
sudo timeout $SECS tcpdump -i $IFACE -s 0 -Z $USER -w $OUT
HASH=$(sha256sum $OUT | cut -d' ' -f1)
COUNT=$(tshark -r $OUT 2>/dev/null | wc -l)
echo "$TS,$TECH,$VAR,$IFACE,$COUNT,$OUT,$HASH" >> ~/captures/notes/capture_log.csv
echo "[+] Done: $COUNT packets | sha256: $HASH"
