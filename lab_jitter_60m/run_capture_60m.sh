#!/usr/bin/env bash
set -euo pipefail

LAB_DIR="/home/datnix/inte2635-c2/lab_jitter_60m"
NET_NAME="c2-isolated-60m"
IMAGE_NAME="c2-lab-60m:latest"
PID_FILE="$LAB_DIR/capture.pid"
DONE_FILE="$LAB_DIR/DONE"
MONITOR_PID=""

echo $$ > "$PID_FILE"
rm -f "$DONE_FILE"

cleanup() {
    local rc=$?
    if [[ -n "$MONITOR_PID" ]]; then
        kill "$MONITOR_PID" >/dev/null 2>&1 || true
    fi
    echo "[lab-60m] $(date '+%F %T') Cleaning up containers and isolated network ($NET_NAME)..."
    docker rm -f c2-implant-60m c2-benign-60m c2-server-60m >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
    exit "$rc"
}
trap cleanup EXIT INT TERM

echo "[lab-60m] $(date '+%F %T') Starting 60-minute isolated lab capture (PID=$$)..."

if ! docker image inspect "$IMAGE_NAME" >/dev/null 2>&1; then
    echo "[lab-60m] Building $IMAGE_NAME..."
    docker build -f "$LAB_DIR/Dockerfile.c2lab" -t "$IMAGE_NAME" "$LAB_DIR"
fi

echo "[lab-60m] Creating --internal Docker network $NET_NAME (zero internet)..."
docker rm -f c2-implant-60m c2-benign-60m c2-server-60m >/dev/null 2>&1 || true
docker network rm "$NET_NAME" >/dev/null 2>&1 || true
docker network create --internal "$NET_NAME"

# Clear any previous pcaps in lab_jitter_60m/pcaps only
rm -f "$LAB_DIR/pcaps/"*.pcap

echo "[lab-60m] Starting c2-server-60m with tc netem (20ms ± 5ms normal) + nginx TLSv1.3/H2 + 8 tcpdump captures..."
docker run -d --name c2-server-60m \
    --network "$NET_NAME" \
    --cap-add NET_RAW --cap-add NET_ADMIN \
    -v "$LAB_DIR:/lab" \
    "$IMAGE_NAME" \
    bash -c '
        set -e
        tc qdisc add dev eth0 root netem delay 20ms 5ms distribution normal
        tc qdisc show dev eth0
        python3 /lab/c2_server_60m.py &
        sleep 2
        nginx -c /lab/nginx_benign.conf
        echo "[c2-server-60m] nginx TLSv1.3/HTTP2 started on ports 18443 & 18444"
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_00.pcap "tcp port 14431" 2>/tmp/td1.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_20.pcap "tcp port 14432" 2>/tmp/td2.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_40.pcap "tcp port 14433" 2>/tmp/td3.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_60.pcap "tcp port 14434" 2>/tmp/td4.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/jitter_80.pcap "tcp port 14435" 2>/tmp/td5.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/lognormal_nonstationary.pcap "tcp port 14436" 2>/tmp/td6.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/benign_api_agent.pcap "tcp port 18443" 2>/tmp/td7.log &
        tcpdump -i eth0 -nn -s 0 -U -w /lab/pcaps/benign_doh_telemetry.pcap "tcp port 18444" 2>/tmp/td8.log &
        wait
    '

sleep 5
docker logs c2-server-60m

echo "[lab-60m] Launching c2-implant-60m (6 C2 TLS 1.3 flows, 3600s) and c2-benign-60m (2 Hard Negative curl/H2 flows, 3600s)..."

docker run --rm --name c2-implant-60m \
    --network "$NET_NAME" \
    --cap-add NET_ADMIN \
    -e C2_SERVER_HOST=c2-server-60m \
    -v "$LAB_DIR:/lab:ro" \
    "$IMAGE_NAME" \
    bash -c '
        set -e
        tc qdisc add dev eth0 root netem delay 20ms 5ms distribution normal
        tc qdisc show dev eth0
        echo "=== PING c2-implant-60m -> c2-server-60m ==="
        ping -c 4 -i 0.5 c2-server-60m
        python3 /lab/c2_implant_60m.py
    ' &
IMPLANT_PID=$!

docker run --rm --name c2-benign-60m \
    --network "$NET_NAME" \
    --cap-add NET_ADMIN \
    -e C2_SERVER_HOST=c2-server-60m \
    -v "$LAB_DIR:/lab:ro" \
    "$IMAGE_NAME" \
    bash -c '
        set -e
        tc qdisc add dev eth0 root netem delay 20ms 5ms distribution normal
        tc qdisc show dev eth0
        echo "=== PING c2-benign-60m -> c2-server-60m ==="
        ping -c 4 -i 0.5 c2-server-60m
        python3 /lab/benign_client_60m.py
    ' &
BENIGN_PID=$!

# Progress reporter every 5 minutes
(
    for m in 5 10 15 20 25 30 35 40 45 50 55 60; do
        sleep 300
        echo "[T=${m}/60m] $(date '+%F %T') PCAP sizes:"
        ls -lh "$LAB_DIR/pcaps" || true
    done
) &
MONITOR_PID=$!

wait "$IMPLANT_PID"
wait "$BENIGN_PID"

kill "$MONITOR_PID" >/dev/null 2>&1 || true
MONITOR_PID=""

echo "[lab-60m] $(date '+%F %T') Both 60-minute workloads finished. Flushing tcpdump..."
sleep 3
docker exec c2-server-60m bash -c 'pkill -INT tcpdump || true; sleep 3; chown -R 1000:1000 /lab/pcaps'

echo "[lab-60m] Final PCAP sizes:"
ls -lh "$LAB_DIR/pcaps"

date -Iseconds > "$DONE_FILE"
echo "[lab-60m] $(date '+%F %T') DONE flag written to $DONE_FILE"
