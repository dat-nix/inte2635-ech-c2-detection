#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="/home/datnix/inte2635-c2/lab_jitter"
NET_NAME="c2-isolated-net"

cleanup() {
    echo "[lab] Cleaning up containers and isolated network..."
    docker rm -f c2-implant c2-server >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[lab] Building c2-lab:latest..."
docker build -f "$LAB_DIR/Dockerfile.c2lab" -t c2-lab:latest "$LAB_DIR"

echo "[lab] Creating --internal Docker network $NET_NAME (zero internet)..."
docker network rm "$NET_NAME" >/dev/null 2>&1 || true
docker network create --internal "$NET_NAME"

echo "[lab] Starting c2-server + 6 tcpdump captures on $NET_NAME..."
docker run -d --name c2-server \
    --network "$NET_NAME" \
    --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$LAB_DIR:/lab" \
    c2-lab:latest \
    bash -c '
        python3 /lab/c2_server.py &
        sleep 2
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_00.pcap "tcp port 14431" 2>/tmp/td1.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_20.pcap "tcp port 14432" 2>/tmp/td2.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_40.pcap "tcp port 14433" 2>/tmp/td3.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_60.pcap "tcp port 14434" 2>/tmp/td4.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_80.pcap "tcp port 14435" 2>/tmp/td5.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/lognormal_nonstationary.pcap "tcp port 14436" 2>/tmp/td6.log &
        wait
    '

sleep 4

echo "[lab] Running c2-implant (6 parallel TLS 1.3 scenarios, interval=2.5s, duration=300s)..."
docker run --rm --name c2-implant \
    --network "$NET_NAME" \
    -e C2_SERVER_HOST=c2-server \
    -v "$LAB_DIR:/lab:ro" \
    c2-lab:latest \
    python3 /lab/c2_implant.py

echo "[lab] Flushing tcpdump captures cleanly..."
sleep 2
docker exec c2-server bash -c 'pkill -INT tcpdump || true; sleep 2; chown -R 1000:1000 /lab/pcaps'

ls -lh "$LAB_DIR/pcaps"
echo "[lab] Capture finished cleanly!"
