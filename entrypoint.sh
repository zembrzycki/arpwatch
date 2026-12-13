#!/bin/bash
# Entrypoint: run scanner immediately then every POLL_INTERVAL seconds

POLL_INTERVAL=${POLL_INTERVAL:-300}

echo "======================================"
echo " ARP Watch Network Scanner"
echo " Poll interval: ${POLL_INTERVAL}s"
echo " Router: ${ROUTER_HOST:-10.0.0.1}"
echo "======================================"

# Initial run immediately on startup
python3 /app/scanner.py

# Then loop on schedule
while true; do
    echo "[SLEEP] Next poll in ${POLL_INTERVAL}s..."
    sleep "${POLL_INTERVAL}"
    python3 /app/scanner.py
done
