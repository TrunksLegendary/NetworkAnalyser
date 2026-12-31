#!/usr/bin/env python3
"""
Network Traffic Analyzer
Scans active connections, flags suspicious activity, and generates an HTML report.

Usage:
    python network_analyzer.py              # single snapshot + HTML report
    python network_analyzer.py --monitor    # live updates every 5s (Ctrl+C to stop & save report)
    python network_analyzer.py --interval 10  # custom refresh interval in seconds
"""

import psutil
import socket
import sys
import os
import argparse
import time
import datetime
import json
from collections import defaultdict

# ── ANSI colors ──────────────────────────────────────────────────────────────
if sys.platform == "win32":
    import ctypes
    ctypes.windll.kernel32.SetConsoleMode(
        ctypes.windll.kernel32.GetStdHandle(-11), 7
    )

RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"
CLEAR  = "\033[2J\033[H"

# ── Suspicious port heuristics ────────────────────────────────────────────────
KNOWN_SAFE_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
    3306, 5432, 6379, 8080, 8443, 8888, 27017,
    # macOS/Windows system
    49152, 49153, 49154, 49155, 49156, 49157,
}

SUSPICIOUS_PORTS = {
    31337: "Back Orifice (classic RAT)",
    1337:  "Common hacker/malware port",
    4444:  "Metasploit default listener",
    5555:  "Android ADB / common malware",
    6666:  "IRC / common malware C2",
    6667:  "IRC botnet",
    6668:  "IRC botnet",
    6669:  "IRC botnet",
    7777:  "Common RAT",
    8888:  "Sometimes used by malware",
    9001:  "Tor relay",
    9050:  "Tor SOCKS proxy",
    9150:  "Tor Browser",
    12345: "NetBus RAT",
    23456: "EvilFTP",
    27374: "SubSeven RAT",
    54321: "Back Orifice 2000",
    65535: "Common backdoor port",
}

SUSPICIOUS_PORT_RANGES = [
    (1, 1023),   # Privileged ports — unexpected outbound is suspicious
]

def is_private_ip(ip: str) -> bool:
    """Return True if IP is RFC1918 / loopback / link-local."""
    if not ip or ip in ("", "0.0.0.0", "::", "::1"):
        return True
    parts = ip.split(".")
    if len(parts) != 4:
        return ip.startswith("fe80") or ip == "::1"
    try:
        a, b = int(parts[0]), int(parts[1])
        return (a == 10 or a == 127 or
                (a == 172 and 16 <= b <= 31) or
                (a == 192 and b == 168) or
                (a == 169 and b == 254))
    except ValueError:
        return False

def reverse_dns(ip: str, timeout: float = 0.5) -> str:
    """Best-effort reverse DNS lookup."""
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""

def get_process_name(pid) -> str:
    if pid is None:
        return "unknown"
    try:
        p = psutil.Process(pid)
        return p.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return f"pid:{pid}"

def classify_connection(conn) -> dict:
    """Return risk level and reasons for a connection."""
    reasons = []
    risk = "low"

    laddr = conn.laddr
    raddr = conn.raddr if conn.raddr else None
    status = conn.status
    pid = conn.pid

    proc = get_process_name(pid)
    remote_ip = raddr.ip if raddr else None
    remote_port = raddr.port if raddr else None
    local_port = laddr.port if laddr else None

    # Only analyze ESTABLISHED outbound connections with a remote address
    if not raddr:
        return {"risk": "info", "reasons": [], "proc": proc,
                "remote_ip": None, "remote_port": None, "local_port": local_port,
                "status": status, "pid": pid, "rdns": ""}

    rdns = reverse_dns(remote_ip) if not is_private_ip(remote_ip) else ""

    # Check known bad ports
    if remote_port in SUSPICIOUS_PORTS:
        reasons.append(f"Port {remote_port}: {SUSPICIOUS_PORTS[remote_port]}")
        risk = "high"

    if local_port in SUSPICIOUS_PORTS:
        reasons.append(f"Local port {local_port}: {SUSPICIOUS_PORTS[local_port]}")
        risk = "high"

    # High-volume connections per process
    # (handled in aggregate later)

    # Privileged outbound ports (1–1023) that aren't standard services
    if remote_port and remote_port < 1024 and remote_port not in KNOWN_SAFE_PORTS:
        reasons.append(f"Outbound to privileged port {remote_port}")
        if risk != "high":
            risk = "medium"

    # Very high ephemeral ports sometimes used by malware
    if remote_port and remote_port > 60000:
        reasons.append(f"Very high remote port {remote_port}")
        if risk == "low":
            risk = "medium"

    # Tor nodes
    if rdns and ("tor" in rdns.lower() or "onion" in rdns.lower()):
        reasons.append(f"Reverse DNS suggests Tor: {rdns}")
        risk = "high"

    return {
        "risk": risk,
        "reasons": reasons,
        "proc": proc,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "local_port": local_port,
        "status": status,
        "pid": pid,
        "rdns": rdns,
    }

def scan() -> list:
    """Scan all network connections and classify them."""
    conns = psutil.net_connections(kind="inet")
    results = []
    for c in conns:
        r = classify_connection(c)
        results.append(r)

    # Aggregate: flag processes with many outbound connections
    proc_counts = defaultdict(int)
    for r in results:
        if r["remote_ip"] and not is_private_ip(r["remote_ip"] or ""):
            proc_counts[r["proc"]] += 1

    for r in results:
        if proc_counts.get(r["proc"], 0) > 20:
            r["reasons"].append(f"Process has {proc_counts[r['proc']]} external connections (possible C2 beaconing)")
            if r["risk"] == "low":
                r["risk"] = "medium"

    # Sort: high → medium → low → info
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    results.sort(key=lambda x: order.get(x["risk"], 4))
    return results

def risk_color(risk: str) -> str:
    return {
        "high":   RED + BOLD,
        "medium": YELLOW,
        "low":    GREEN,
        "info":   DIM,
    }.get(risk, RESET)

def print_terminal(results: list, ts: str):
    """Render results to the terminal."""
    high   = [r for r in results if r["risk"] == "high"]
    medium = [r for r in results if r["risk"] == "medium"]
    low    = [r for r in results if r["risk"] == "low"]
    info   = [r for r in results if r["risk"] == "info"]

    total = len([r for r in results if r["remote_ip"]])

    print(f"\n{BOLD}{CYAN}╔══════════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}{CYAN}║          Network Traffic Analyzer  —  {ts:<19}║{RESET}")
    print(f"{BOLD}{CYAN}╚══════════════════════════════════════════════════════════╝{RESET}\n")

    print(f"  Total active connections : {BOLD}{total}{RESET}")
    print(f"  {RED+BOLD}High risk   : {len(high)}{RESET}   "
          f"{YELLOW}Medium risk : {len(medium)}{RESET}   "
          f"{GREEN}Low risk    : {len(low)}{RESET}\n")

    def print_section(label, color, items, show_if_empty=False):
        if not items and not show_if_empty:
            return
        print(f"{color}{BOLD}── {label} ({'none' if not items else len(items)}) ──{RESET}")
        if not items:
            print(f"  {DIM}No connections in this category.{RESET}\n")
            return
        for r in items:
            proc = r["proc"][:25].ljust(25)
            rip  = (r["remote_ip"] or "").ljust(17)
            rport = str(r["remote_port"] or "").rjust(5)
            rdns = f" ({r['rdns']})" if r["rdns"] else ""
            print(f"  {color}{proc}{RESET}  {rip}:{rport}{DIM}{rdns}{RESET}")
            for reason in r["reasons"]:
                print(f"    {YELLOW}⚠ {reason}{RESET}")
        print()

    print_section("HIGH RISK", RED, high, show_if_empty=True)
    print_section("MEDIUM RISK", YELLOW, medium)
    print_section("LOW RISK (sample)", GREEN, low[:10])
    if len(low) > 10:
        print(f"  {DIM}... and {len(low)-10} more low-risk connections (see HTML report){RESET}\n")

def generate_html(results: list, ts: str, out_path: str):
    """Write a self-contained HTML report."""
    risk_counts = defaultdict(int)
    for r in results:
        risk_counts[r["risk"]] += 1

    rows = []
    for r in results:
        if not r["remote_ip"]:
            continue
        color = {"high": "#ff4c4c", "medium": "#f0a500", "low": "#4caf50", "info": "#888"}.get(r["risk"], "#888")
        badge = f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:0.8em">{r["risk"].upper()}</span>'
        reasons_html = "".join(f'<li style="color:{color}">{x}</li>' for x in r["reasons"]) or "<li style='color:#888'>None detected</li>"
        rdns = f'<br><small style="color:#aaa">{r["rdns"]}</small>' if r["rdns"] else ""
        rows.append(f"""
        <tr>
          <td>{badge}</td>
          <td>{r["proc"]}</td>
          <td>{r["remote_ip"]}{rdns}</td>
          <td>{r["remote_port"] or ''}</td>
          <td>{r["local_port"] or ''}</td>
          <td>{r["status"]}</td>
          <td><ul style="margin:0;padding-left:16px">{reasons_html}</ul></td>
        </tr>""")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network Analysis Report — {ts}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0f1117; color:#e2e8f0; padding:24px; }}
  h1 {{ font-size:1.6rem; margin-bottom:4px; color:#7dd3fc; }}
  .subtitle {{ color:#64748b; font-size:0.9rem; margin-bottom:24px; }}
  .stats {{ display:flex; gap:16px; margin-bottom:24px; flex-wrap:wrap; }}
  .stat-card {{ background:#1e2333; border-radius:8px; padding:16px 24px; flex:1; min-width:120px; }}
  .stat-card .val {{ font-size:2rem; font-weight:700; }}
  .stat-card .lbl {{ font-size:0.8rem; color:#94a3b8; text-transform:uppercase; letter-spacing:.05em; }}
  table {{ width:100%; border-collapse:collapse; background:#1e2333; border-radius:8px; overflow:hidden; }}
  th {{ background:#2d3748; padding:10px 12px; text-align:left; font-size:0.8rem; text-transform:uppercase;
        letter-spacing:.05em; color:#94a3b8; }}
  td {{ padding:10px 12px; border-bottom:1px solid #2d3748; font-size:0.85rem; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  tr:hover td {{ background:#263044; }}
  input {{ background:#1e2333; border:1px solid #2d3748; color:#e2e8f0; padding:8px 12px;
           border-radius:6px; margin-bottom:16px; width:320px; font-size:0.9rem; }}
</style>
</head>
<body>
<h1>🔍 Network Traffic Analysis</h1>
<div class="subtitle">Generated: {ts}</div>

<div class="stats">
  <div class="stat-card">
    <div class="val" style="color:#ff4c4c">{risk_counts['high']}</div>
    <div class="lbl">High Risk</div>
  </div>
  <div class="stat-card">
    <div class="val" style="color:#f0a500">{risk_counts['medium']}</div>
    <div class="lbl">Medium Risk</div>
  </div>
  <div class="stat-card">
    <div class="val" style="color:#4caf50">{risk_counts['low']}</div>
    <div class="lbl">Low Risk</div>
  </div>
  <div class="stat-card">
    <div class="val" style="color:#7dd3fc">{sum(risk_counts.values())}</div>
    <div class="lbl">Total Connections</div>
  </div>
</div>

<input type="text" id="filter" placeholder="Filter by process, IP, port…" oninput="filterTable()" />

<table id="results-table">
  <thead>
    <tr>
      <th>Risk</th><th>Process</th><th>Remote IP</th>
      <th>Remote Port</th><th>Local Port</th><th>Status</th><th>Findings</th>
    </tr>
  </thead>
  <tbody>
    {''.join(rows)}
  </tbody>
</table>

<script>
function filterTable() {{
  const q = document.getElementById('filter').value.toLowerCase();
  const rows = document.querySelectorAll('#results-table tbody tr');
  rows.forEach(r => {{
    r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

def main():
    parser = argparse.ArgumentParser(description="Network Traffic Analyzer")
    parser.add_argument("--monitor", action="store_true", help="Live mode (refreshes every --interval seconds)")
    parser.add_argument("--interval", type=int, default=5, help="Refresh interval in seconds (monitor mode)")
    parser.add_argument("--output", default="network_report.html", help="HTML report filename")
    args = parser.parse_args()

    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), args.output)
    results = []

    if args.monitor:
        print(f"{CYAN}Starting live monitor (Ctrl+C to stop and save report)…{RESET}")
        try:
            while True:
                ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                results = scan()
                print(CLEAR, end="")
                print_terminal(results, ts)
                print(f"{DIM}  Refreshing in {args.interval}s — Ctrl+C to stop{RESET}")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print(f"\n\n{CYAN}Saving report…{RESET}")
    else:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"{CYAN}Scanning connections…{RESET}")
        results = scan()
        print_terminal(results, ts)

    if results:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        generate_html(results, ts, out_path)
        print(f"\n{GREEN}✔ HTML report saved → {out_path}{RESET}\n")

if __name__ == "__main__":
    main()
