# ARP Watch Network Scanner

Dockerized network inventory for a Cisco IOS XE router. Polls the router's ARP
table over SNMP v2c, resolves hostnames via reverse DNS, keeps a MAC-keyed flat
file of every device ever seen, sends a syslog alert for each new device, and
serves a dark-themed HTML page.

## Screenshot

![ARP Watch Network Scanner](docs/screenshot.png)

*Rendered with the real page generator using sample data. Grey rows have no
hostname, red rows were first seen today, and italic rows at the bottom are
known devices that are no longer in the ARP table.*

## Behavior
- MAC address is the primary key; records are never deleted.
- IP is cleared on records not present in the current ARP table.
- Hostnames come from reverse DNS (the container uses host networking).
- Incomplete/invalid ARP entries and IPs outside `ALLOWED_SUBNETS` are ignored.
- New device -> UDP syslog: `New Network Device Detected: {MAC} - {IP}`.
- Rows for devices first seen today are shown in red. Timestamps are America/New_York.
- Vendor lookup uses `data/mac_vendors.json` (edit it live; no rebuild needed).

## Configure
Edit the variables at the top of `scanner.py`:
`SNMP` (host, community), `ALLOWED_SUBNETS`, `SYSLOG_*`.
Replace `YOUR_COMMUNITY` with your read-only SNMP community.
Poll interval is `POLL_INTERVAL` in `docker-compose.yml` (seconds).

## Run
    docker compose build --no-cache
    docker compose up -d
    docker compose logs -f

Page: `http://<host>:8882`

## Files
| File | Purpose |
|---|---|
| scanner.py | SNMP poll, merge, syslog, HTML generation |
| entrypoint.sh | Runs scanner on an interval |
| nginx.conf / supervisord.conf | Serve `/data` on 8882, supervise processes |
| data/mac_vendors.json | OUI prefix to vendor map (mounted volume) |
