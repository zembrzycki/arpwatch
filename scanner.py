#!/usr/bin/env python3
"""
ARP Watch Network Scanner
Polls Cisco router via SNMP for ARP table, resolves hostnames via reverse DNS,
generates HTML report, sends syslog alerts for new devices.
"""

import ipaddress
import json
import re
import socket
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from pysnmp.hlapi import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    nextCmd,
)

# ==============================================================================
# CONFIGURATION - All variables defined here
# ==============================================================================

SNMP = {
    "host":      "10.0.0.1",        # router IP
    "community": "YOUR_COMMUNITY",  # SNMP v2c read-only community string
    "port":      161,
    "timeout":   5,                 # seconds per request
    "retries":   2,
}

# Only include ARP entries from these subnets (CIDR notation)
ALLOWED_SUBNETS = [
    "10.10.10.0/24",
]

# OIDs - ipNetToMediaTable (RFC 1213)
OID_ARP_MAC  = "1.3.6.1.2.1.4.22.1.2"  # MAC address (hex bytes)
OID_ARP_TYPE = "1.3.6.1.2.1.4.22.1.4"  # 2=invalid, 3=dynamic, 4=static

SYSLOG_HOST     = "10.10.10.10"     # syslog collector
SYSLOG_PORT     = 514
SYSLOG_FACILITY = 16                # local0
SYSLOG_SEVERITY = 5                 # notice

DATA_DIR     = Path("/data")
DATA_FILE    = DATA_DIR / "arp_data.json"
HTML_FILE    = DATA_DIR / "index.html"
VENDORS_FILE = DATA_DIR / "mac_vendors.json"

PAGE_TITLE = "ARP Watch Network Scanner"
TZ         = ZoneInfo("America/New_York")

RANDOMISED_PREFIXES = {"2", "6", "A", "E"}  # locally administered MACs

# ==============================================================================
# TIME HELPER
# ==============================================================================

def now() -> datetime:
    """Return current time in EST/EDT."""
    return datetime.now(tz=TZ)

def now_iso() -> str:
    """Return current EST time as ISO string without timezone suffix."""
    return now().strftime("%Y-%m-%dT%H:%M:%S")

def now_display() -> str:
    """Return current EST time formatted for display."""
    return now().strftime("%A %d %B %Y  %H:%M:%S %Z")

def today_prefix() -> str:
    """Return today's date prefix for new-today detection."""
    return now().strftime("%Y-%m-%d")

# ==============================================================================
# MAC VENDOR FILE
# ==============================================================================

def load_vendors() -> dict:
    """Load MAC vendor lookup from JSON file. Falls back to empty dict."""
    if VENDORS_FILE.exists():
        try:
            with open(VENDORS_FILE) as f:
                return json.load(f)
        except Exception as e:
            print(f"[WARN] Could not load {VENDORS_FILE}: {e}", file=sys.stderr)
    else:
        print(f"[WARN] {VENDORS_FILE} not found - vendor lookup disabled", file=sys.stderr)
    return {}

# ==============================================================================
# SYSLOG
# ==============================================================================

def send_syslog(message: str) -> None:
    """Send a UDP syslog message (RFC 3164)."""
    priority  = (SYSLOG_FACILITY * 8) + SYSLOG_SEVERITY
    hostname  = socket.gethostname()
    timestamp = now().strftime("%b %d %H:%M:%S")
    packet    = f"<{priority}>{timestamp} {hostname} arpwatch: {message}"
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(packet.encode("utf-8"), (SYSLOG_HOST, SYSLOG_PORT))
        sock.close()
        print(f"[SYSLOG] {message}")
    except Exception as e:
        print(f"[SYSLOG ERROR] {e}", file=sys.stderr)

# ==============================================================================
# MAC UTILITIES
# ==============================================================================

def normalise_mac(raw_bytes) -> str:
    """
    Convert SNMP OctetString MAC bytes to uppercase colon-separated string.
    Accepts either bytes or a hex string fallback.
    """
    if isinstance(raw_bytes, bytes):
        return ":".join(f"{b:02X}" for b in raw_bytes)
    clean = re.sub(r"[^0-9a-fA-F]", "", str(raw_bytes))
    if len(clean) != 12:
        return str(raw_bytes).upper()
    return ":".join(clean[i:i+2] for i in range(0, 12, 2)).upper()

def mac_oui(mac: str) -> str:
    """Extract 6-char OUI from normalised MAC (strip colons)."""
    return mac.replace(":", "")[:6].upper()

def is_randomised_mac(mac: str) -> bool:
    """Detect locally administered (randomised) MAC addresses."""
    clean = mac.replace(":", "")
    if len(clean) < 2:
        return False
    return clean[1].upper() in RANDOMISED_PREFIXES

def lookup_vendor(mac: str, vendors: dict) -> str:
    """Return vendor string for a MAC address."""
    if is_randomised_mac(mac):
        return "Randomised MAC (Private)"
    oui = mac_oui(mac)
    return vendors.get(oui, "Unknown")

# ==============================================================================
# IP UTILITIES
# ==============================================================================

def ip_sort_key(ip: str):
    """Return sortable tuple for an IP address string."""
    try:
        return tuple(int(p) for p in ip.split("."))
    except Exception:
        return (999, 999, 999, 999)

def ip_in_allowed_subnets(ip: str) -> bool:
    """Return True if IP falls within any of the ALLOWED_SUBNETS."""
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(subnet, strict=False)
                   for subnet in ALLOWED_SUBNETS)
    except ValueError:
        return False

def resolve_hostname(ip: str) -> str:
    """
    Reverse DNS lookup for an IP address.
    Returns short hostname (strips domain) or empty string on failure.
    """
    try:
        fqdn = socket.gethostbyaddr(ip)[0]
        return fqdn.split(".")[0] if "." in fqdn else fqdn
    except (socket.herror, socket.gaierror):
        return ""

# ==============================================================================
# SNMP ARP COLLECTION
# ==============================================================================

def get_arp_entries() -> dict:
    """
    Walk ipNetToMediaTable via SNMP v2c.
    Returns dict keyed by MAC: { "ip": str }
    Skips invalid entries (type=2) and IPs outside ALLOWED_SUBNETS.

    OID suffix format: <ifIndex>.<ip1>.<ip2>.<ip3>.<ip4>
    """
    mac_table  = {}
    ip_table   = {}
    type_table = {}

    transport = UdpTransportTarget(
        (SNMP["host"], SNMP["port"]),
        timeout=SNMP["timeout"],
        retries=SNMP["retries"],
    )
    auth = CommunityData(SNMP["community"], mpModel=1)  # SNMPv2c

    # Walk MAC addresses
    print(f"[SNMP] Walking ARP MAC table from {SNMP['host']}...")
    for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
        SnmpEngine(), auth, transport, ContextData(),
        ObjectType(ObjectIdentity(OID_ARP_MAC)),
        lexicographicMode=False,
    ):
        if errorIndication:
            print(f"[SNMP ERROR] {errorIndication}", file=sys.stderr)
            break
        if errorStatus:
            print(f"[SNMP ERROR] {errorStatus.prettyPrint()}", file=sys.stderr)
            break
        for varBind in varBinds:
            oid_str = str(varBind[0])
            suffix  = oid_str.replace(OID_ARP_MAC + ".", "")
            parts   = suffix.split(".")
            if len(parts) < 5:
                continue
            ip = ".".join(parts[1:5])
            try:
                mac = normalise_mac(bytes(varBind[1]))
            except Exception:
                mac = normalise_mac(str(varBind[1]))
            mac_table[suffix] = mac
            ip_table[suffix]  = ip

    # Walk entry types to identify invalid entries
    print(f"[SNMP] Walking ARP type table...")
    for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
        SnmpEngine(), auth, transport, ContextData(),
        ObjectType(ObjectIdentity(OID_ARP_TYPE)),
        lexicographicMode=False,
    ):
        if errorIndication:
            break
        if errorStatus:
            break
        for varBind in varBinds:
            oid_str = str(varBind[0])
            suffix  = oid_str.replace(OID_ARP_TYPE + ".", "")
            try:
                type_table[suffix] = int(varBind[1])
            except Exception:
                pass

    # Build final entries - exclude invalid and non-allowed subnets
    entries = {}
    for suffix, mac in mac_table.items():
        entry_type = type_table.get(suffix, 3)
        if entry_type == 2:
            continue
        ip = ip_table.get(suffix)
        if not ip:
            continue
        if not ip_in_allowed_subnets(ip):
            continue
        entries[mac] = {"ip": ip}

    print(f"[SNMP] {len(entries)} valid ARP entries retrieved")
    return entries

# ==============================================================================
# DATA STORE
# ==============================================================================

def load_existing() -> dict:
    """Load existing ARP data from JSON flat file. Returns {} if not found."""
    if DATA_FILE.exists():
        try:
            with open(DATA_FILE) as f:
                return json.load(f)
        except Exception as e:
            print(f"[WARN] Could not load existing data: {e}", file=sys.stderr)
    return {}

def save_data(data: dict) -> None:
    """Write ARP data to JSON flat file."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=2)

# ==============================================================================
# MERGE LOGIC
# ==============================================================================

def merge_records(existing: dict, arp: dict, vendors: dict) -> tuple[dict, list]:
    """
    Merge new ARP poll into existing records.

    Rules:
    - MAC is primary key - records are never deleted
    - Active MACs: IP updated, hostname resolved, last_seen updated
    - Stale MACs (not in current ARP poll): IP cleared to empty string
      so duplicate IPs don't persist after DHCP reassignment
    - Hostname retained on stale records if previously known
    - Returns (merged_dict, list_of_new_macs)
    """
    merged      = dict(existing)
    new_macs    = []
    active_macs = set(arp.keys())

    # Update or add active ARP entries
    for mac, arp_data in arp.items():
        ip       = arp_data["ip"]
        hostname = resolve_hostname(ip)
        vendor   = lookup_vendor(mac, vendors)
        is_new   = mac not in merged

        if is_new:
            new_macs.append(mac)
            merged[mac] = {
                "mac":        mac,
                "ip":         ip,
                "hostname":   hostname,
                "vendor":     vendor,
                "first_seen": now_iso(),
                "last_seen":  now_iso(),
            }
        else:
            merged[mac]["ip"]        = ip
            merged[mac]["vendor"]    = vendor
            merged[mac]["last_seen"] = now_iso()
            # Always update hostname if we resolved one
            if hostname:
                merged[mac]["hostname"] = hostname

    # Clear IP from stale records - MAC not seen in this poll cycle
    stale_cleared = 0
    for mac, rec in merged.items():
        if mac not in active_macs and rec.get("ip"):
            print(f"[STALE] Clearing IP {rec['ip']} from {mac} ({rec.get('hostname', 'unknown')})")
            merged[mac]["ip"] = ""
            stale_cleared += 1

    if stale_cleared:
        print(f"[STALE] Cleared IP from {stale_cleared} inactive record(s)")

    return merged, new_macs

# ==============================================================================
# HTML GENERATION
# ==============================================================================

def generate_html(data: dict) -> None:
    """Generate the HTML report from current data dict."""

    # Sort: active records (have IP) first by IP, then inactive (no IP) by hostname
    active   = sorted(
        [r for r in data.values() if r.get("ip")],
        key=lambda r: ip_sort_key(r["ip"])
    )
    inactive = sorted(
        [r for r in data.values() if not r.get("ip")],
        key=lambda r: r.get("hostname", "") or r.get("mac", "")
    )
    records   = active + inactive
    timestamp = now_display()
    total     = len(records)
    named     = sum(1 for r in records if r.get("hostname"))
    today     = today_prefix()

    rows = ""
    for r in records:
        hostname   = r.get("hostname") or ""
        ip         = r.get("ip") or ""
        host_class = "named" if hostname else "unnamed"
        if not ip:
            host_class += " stale"
        first_seen = r.get("first_seen", "")
        if first_seen.startswith(today):
            host_class += " new-today"
        rows += f"""
        <tr class="{host_class}">
            <td>{ip}</td>
            <td class="mono">{r['mac']}</td>
            <td>{hostname}</td>
            <td>{r.get('vendor','Unknown')}</td>
            <td>{first_seen}</td>
            <td>{r.get('last_seen','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="refresh" content="300">
<title>{PAGE_TITLE}</title>
<style>
  :root {{
    --bg:       #0f1117; --surface: #1a1d27; --surface2: #22263a;
    --border:   #2e3450; --accent:  #4f9cf9; --text:     #e2e8f0;
    --text-dim: #8892a4; --named:   #e2e8f0; --unnamed:  #8892a4;
    --radius:   8px;
    --font:     'Segoe UI', system-ui, -apple-system, sans-serif;
    --mono:     'Cascadia Code', 'Fira Code', 'Consolas', monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: var(--font); font-size: 14px; min-height: 100vh; }}
  header {{ background: linear-gradient(135deg, var(--surface) 0%, var(--surface2) 100%); border-bottom: 1px solid var(--border); padding: 20px 32px; display: flex; align-items: center; gap: 16px; }}
  .site-icon {{ width: 40px; height: 40px; flex-shrink: 0; }}
  h1 {{ font-size: 22px; font-weight: 600; color: var(--text); }}
  h1 span {{ color: var(--accent); }}
  .header-meta {{ margin-left: auto; text-align: right; color: var(--text-dim); font-size: 12px; line-height: 1.6; }}
  .stats {{ display: flex; gap: 16px; padding: 16px 32px; background: var(--surface); border-bottom: 1px solid var(--border); }}
  .stat-card {{ background: var(--surface2); border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 20px; min-width: 120px; }}
  .stat-card .value {{ font-size: 24px; font-weight: 700; color: var(--accent); }}
  .stat-card .label {{ font-size: 11px; color: var(--text-dim); text-transform: uppercase; letter-spacing: 0.8px; margin-top: 2px; }}
  .controls {{ padding: 16px 32px; display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }}
  .search-wrap {{ position: relative; flex: 1; max-width: 380px; }}
  .search-wrap input {{ width: 100%; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); color: var(--text); font-size: 13px; padding: 8px 12px 8px 36px; outline: none; transition: border-color .2s; }}
  .search-wrap input:focus {{ border-color: var(--accent); }}
  .search-wrap::before {{ content: '⌕'; position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--text-dim); font-size: 16px; pointer-events: none; }}
  .filter-btns {{ display: flex; gap: 8px; }}
  .filter-btn {{ background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); color: var(--text-dim); cursor: pointer; font-size: 12px; padding: 7px 14px; transition: all .2s; }}
  .filter-btn:hover, .filter-btn.active {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  .table-wrap {{ padding: 0 32px 32px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }}
  thead {{ background: var(--surface2); }}
  th {{ padding: 11px 14px; text-align: left; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.8px; color: var(--text-dim); border-bottom: 1px solid var(--border); cursor: pointer; user-select: none; white-space: nowrap; }}
  th:hover {{ color: var(--accent); }}
  th .sort-indicator {{ display: inline-block; margin-left: 4px; opacity: 0.4; font-size: 10px; }}
  th.sorted-asc .sort-indicator::after  {{ content: ' ▲'; opacity: 1; color: var(--accent); }}
  th.sorted-desc .sort-indicator::after {{ content: ' ▼'; opacity: 1; color: var(--accent); }}
  td {{ padding: 10px 14px; border-bottom: 1px solid var(--border); color: var(--text); vertical-align: middle; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: rgba(79,156,249,0.05); }}
  tr.named td    {{ color: var(--named); }}
  tr.unnamed td  {{ color: var(--unnamed); }}
  tr.unnamed td:first-child {{ color: var(--text-dim); }}
  tr.new-today td {{ color: #ef4444 !important; }}
  tr.stale td    {{ color: #4a5068 !important; font-style: italic; }}
  .mono {{ font-family: var(--mono); font-size: 13px; letter-spacing: 0.5px; }}
  footer {{ text-align: center; padding: 16px; color: var(--text-dim); font-size: 11px; border-top: 1px solid var(--border); }}
  tr.hidden {{ display: none; }}
</style>
</head>
<body>
<header>
  <svg class="site-icon" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
    <circle cx="12" cy="12" r="2" fill="#4f9cf9"/>
    <path d="M12 12 L18 6" stroke="#4f9cf9" stroke-width="1.5" stroke-linecap="round" opacity="0.9"/>
    <circle cx="12" cy="12" r="4.5" stroke="#4f9cf9" stroke-width="1" opacity="0.5" fill="none"/>
    <circle cx="12" cy="12" r="7.5" stroke="#4f9cf9" stroke-width="1" opacity="0.3" fill="none"/>
    <circle cx="12" cy="12" r="10.5" stroke="#4f9cf9" stroke-width="1" opacity="0.15" fill="none"/>
    <line x1="12" y1="2" x2="12" y2="22" stroke="#2e3450" stroke-width="0.5"/>
    <line x1="2" y1="12" x2="22" y2="12" stroke="#2e3450" stroke-width="0.5"/>
  </svg>
  <div>
    <h1>ARP <span>Watch</span> Network Scanner</h1>
    <div style="color:var(--text-dim);font-size:12px;margin-top:3px;">7p.net &nbsp;·&nbsp; {SNMP['host']}</div>
  </div>
  <div class="header-meta">
    <div>Last updated</div>
    <div style="color:var(--text);font-weight:500;">{timestamp}</div>
    <div style="margin-top:4px;">Auto-refresh every 5 min</div>
  </div>
</header>
<div class="stats">
  <div class="stat-card"><div class="value">{len(active)}</div><div class="label">Active</div></div>
  <div class="stat-card"><div class="value">{named}</div><div class="label">Named</div></div>
  <div class="stat-card"><div class="value">{len(inactive)}</div><div class="label">Inactive</div></div>
  <div class="stat-card"><div class="value">{total}</div><div class="label">Total Known</div></div>
</div>
<div class="controls">
  <div class="search-wrap">
    <input type="text" id="searchBox" placeholder="Search IP, MAC, hostname, vendor…" oninput="filterTable()">
  </div>
  <div class="filter-btns">
    <button class="filter-btn active" onclick="setFilter('all', this)">All</button>
    <button class="filter-btn" onclick="setFilter('active', this)">Active</button>
    <button class="filter-btn" onclick="setFilter('named', this)">Named</button>
    <button class="filter-btn" onclick="setFilter('unnamed', this)">Unknown</button>
    <button class="filter-btn" onclick="setFilter('stale', this)">Inactive</button>
  </div>
</div>
<div class="table-wrap">
<table id="arpTable">
  <thead>
    <tr>
      <th onclick="sortTable(0)" class="sorted-asc">IP Address <span class="sort-indicator"></span></th>
      <th onclick="sortTable(1)">MAC Address <span class="sort-indicator"></span></th>
      <th onclick="sortTable(2)">Hostname <span class="sort-indicator"></span></th>
      <th onclick="sortTable(3)">Vendor <span class="sort-indicator"></span></th>
      <th onclick="sortTable(4)">First Seen <span class="sort-indicator"></span></th>
      <th onclick="sortTable(5)">Last Seen <span class="sort-indicator"></span></th>
    </tr>
  </thead>
  <tbody id="tableBody">
{rows}
  </tbody>
</table>
</div>
<footer>ARP Watch &nbsp;·&nbsp; SNMP polling {SNMP['host']} every 5 minutes &nbsp;·&nbsp; {timestamp}</footer>
<script>
  let sortCol = 0, sortAsc = true, activeFilter = 'all';
  function ipToNum(ip) {{ const p = ip.split('.').map(Number); return ((p[0]<<24)|(p[1]<<16)|(p[2]<<8)|p[3]) >>> 0; }}
  function sortTable(col) {{
    const tbody = document.getElementById('tableBody');
    const rows  = Array.from(tbody.querySelectorAll('tr'));
    if (sortCol === col) {{ sortAsc = !sortAsc; }} else {{ sortCol = col; sortAsc = true; }}
    rows.sort((a, b) => {{
      let av = a.cells[col]?.textContent.trim() || '';
      let bv = b.cells[col]?.textContent.trim() || '';
      if (col === 0) {{
        if (!av) return 1; if (!bv) return -1;
        av = ipToNum(av); bv = ipToNum(bv);
        return sortAsc ? av - bv : bv - av;
      }}
      return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
    }});
    rows.forEach(r => tbody.appendChild(r));
    updateSortIndicators(col);
    applyVisibility();
  }}
  function updateSortIndicators(col) {{
    document.querySelectorAll('th').forEach((th, i) => {{
      th.classList.remove('sorted-asc','sorted-desc');
      if (i === col) th.classList.add(sortAsc ? 'sorted-asc' : 'sorted-desc');
    }});
  }}
  function setFilter(f, btn) {{
    activeFilter = f;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyVisibility();
  }}
  function filterTable() {{ applyVisibility(); }}
  function applyVisibility() {{
    const q = document.getElementById('searchBox').value.toLowerCase();
    document.querySelectorAll('#tableBody tr').forEach(row => {{
      const text     = row.textContent.toLowerCase();
      const isNamed  = row.classList.contains('named');
      const isStale  = row.classList.contains('stale');
      const isActive = !isStale;
      const matchSearch = !q || text.includes(q);
      const matchFilter = activeFilter === 'all'
        || (activeFilter === 'active'  &&  isActive)
        || (activeFilter === 'named'   &&  isNamed)
        || (activeFilter === 'unnamed' && !isNamed && isActive)
        || (activeFilter === 'stale'   &&  isStale);
      row.classList.toggle('hidden', !(matchSearch && matchFilter));
    }});
  }}
</script>
</body>
</html>"""

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(HTML_FILE, "w") as f:
        f.write(html)
    print(f"[HTML] Written to {HTML_FILE}")

# ==============================================================================
# MAIN
# ==============================================================================

def main():
    print(f"[{now_iso()}] Starting ARP poll...")

    existing = load_existing()
    vendors  = load_vendors()
    print(f"[DATA] {len(existing)} existing records, {len(vendors)} vendor prefixes loaded")

    try:
        arp_entries = get_arp_entries()
    except Exception as e:
        print(f"[ERROR] SNMP poll failed: {e}", file=sys.stderr)
        if existing:
            generate_html(existing)
        sys.exit(1)

    merged, new_macs = merge_records(existing, arp_entries, vendors)

    if new_macs:
        print(f"[NEW] {len(new_macs)} new device(s) detected")
        for mac in new_macs:
            rec = merged[mac]
            msg = f"New Network Device Detected: {mac} - {rec['ip']}"
            if rec.get("hostname"):
                msg += f" ({rec['hostname']})"
            msg += f" [{rec.get('vendor', 'Unknown')}]"
            send_syslog(msg)

    save_data(merged)
    print(f"[DATA] {len(merged)} records saved")
    generate_html(merged)
    print(f"[DONE] Poll complete. {len(new_macs)} new device(s).")

if __name__ == "__main__":
    main()
