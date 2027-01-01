#!/usr/bin/env python3
"""
Network Traffic Analyzer

Inspects active network connections, flags suspicious ports or traffic patterns,
and exports a searchable HTML report.

Examples:
    python network_analyzer.py
    python network_analyzer.py --monitor --interval 10
"""

import argparse
import datetime
import functools
import html
import ipaddress
import re
import socket
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psutil

# Enable ANSI escape sequences on Windows terminals
if sys.platform == "win32":
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
CYAN = "\033[96m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"
CLEAR = "\033[2J\033[H"

# Common legitimate ports to ignore when flagging privileged outbound traffic
STANDARD_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
    3306, 5432, 6379, 8080, 8443, 8888, 27017,
}

# Ports frequently associated with malware, RATs, or anonymization networks
FLAGGED_PORTS = {
    1337:  "Common hacker/malware port",
    4444:  "Metasploit default listener",
    5555:  "Android ADB / common malware",
    6666:  "IRC / malware C2",
    6667:  "IRC botnet",
    6668:  "IRC botnet",
    6669:  "IRC botnet",
    7777:  "Common RAT",
    8888:  "Alternative HTTP / occasional malware C2",
    9001:  "Tor relay",
    9050:  "Tor SOCKS proxy",
    9150:  "Tor Browser",
    12345: "NetBus RAT",
    23456: "EvilFTP",
    27374: "SubSeven RAT",
    31337: "Back Orifice RAT",
    54321: "Back Orifice 2000",
    65535: "Common backdoor port",
}

# Has to be its own word, otherwise "accelerator" gets flagged as Tor
TOR_NAME = re.compile(r"(?<![a-z])(tor|onion)(exit|relay|node|project|servers)?(?![a-z])")


def is_local_or_private(ip: str) -> bool:
    """Check if an IP address is private, loopback, or link-local."""
    if not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified
    except ValueError:
        return False


@functools.lru_cache(maxsize=512)
def resolve_hostname(ip: str) -> str:
    """Best-effort reverse DNS lookup with caching to keep scans fast."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return ""


def get_process_name(pid: int | None) -> str:
    if pid is None:
        return "unknown"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return f"pid:{pid}"


def evaluate_connection(conn) -> dict:
    """Analyze a single socket connection and assign a risk level."""
    laddr = conn.laddr
    raddr = conn.raddr or None
    proc = get_process_name(conn.pid)

    local_port = laddr.port if laddr else None
    remote_ip = raddr.ip if raddr else None
    remote_port = raddr.port if raddr else None

    if not raddr:
        return {
            "risk": "info",
            "reasons": [],
            "proc": proc,
            "remote_ip": None,
            "remote_port": None,
            "local_port": local_port,
            "status": conn.status,
            "pid": conn.pid,
            "rdns": "",
        }

    reasons = []
    risk = "low"
    rdns = "" if is_local_or_private(remote_ip) else resolve_hostname(remote_ip)

    if remote_port in FLAGGED_PORTS:
        reasons.append(f"Remote port {remote_port}: {FLAGGED_PORTS[remote_port]}")
        risk = "high"

    if local_port in FLAGGED_PORTS:
        reasons.append(f"Local port {local_port}: {FLAGGED_PORTS[local_port]}")
        risk = "high"

    if remote_port and remote_port < 1024 and remote_port not in STANDARD_PORTS:
        reasons.append(f"Outbound to non-standard privileged port {remote_port}")
        if risk != "high":
            risk = "medium"

    if remote_port and remote_port > 60000:
        reasons.append(f"High ephemeral remote port ({remote_port})")
        if risk == "low":
            risk = "medium"

    if TOR_NAME.search(rdns.lower()):
        reasons.append(f"Reverse DNS matches Tor node: {rdns}")
        risk = "high"

    return {
        "risk": risk,
        "reasons": reasons,
        "proc": proc,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "local_port": local_port,
        "status": conn.status,
        "pid": conn.pid,
        "rdns": rdns,
    }


def scan_connections() -> list[dict]:
    """Gather all active inet connections, apply heuristics, and sort by severity."""
    connections = psutil.net_connections(kind="inet")

    # Look up all the hostnames at once, a slow one can take several seconds
    remote_ips = {c.raddr.ip for c in connections if c.raddr}
    public_ips = [ip for ip in remote_ips if not is_local_or_private(ip)]
    with ThreadPoolExecutor(max_workers=50) as pool:
        list(pool.map(resolve_hostname, public_ips))

    results = [evaluate_connection(c) for c in connections]

    # Flag processes maintaining an unusually high number of external sockets
    external_counts = Counter(
        r["proc"] for r in results
        if r["remote_ip"] and not is_local_or_private(r["remote_ip"])
    )

    for r in results:
        count = external_counts[r["proc"]]
        if count > 20:
            r["reasons"].append(f"High external connection volume ({count} sockets)")
            if r["risk"] == "low":
                r["risk"] = "medium"

    severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    results.sort(key=lambda item: severity_rank.get(item["risk"], 4))
    return results


def print_summary(results: list[dict], timestamp: str) -> None:
    """Print a clean breakdown of active connections to stdout."""
    active = [r for r in results if r["remote_ip"]]
    high = [r for r in active if r["risk"] == "high"]
    medium = [r for r in active if r["risk"] == "medium"]
    low = [r for r in active if r["risk"] == "low"]

    print(f"\n{BOLD}{CYAN}Network Traffic Snapshot — {timestamp}{RESET}")
    print("-" * 60)
    print(
        f"Active: {BOLD}{len(active)}{RESET}  |  "
        f"{RED}{BOLD}High: {len(high)}{RESET}  |  "
        f"{YELLOW}Medium: {len(medium)}{RESET}  |  "
        f"{GREEN}Low: {len(low)}{RESET}\n"
    )

    def render_group(title: str, color: str, items: list[dict], always_show: bool = False):
        if not items and not always_show:
            return
        print(f"{color}{BOLD}[{title}] ({len(items)}){RESET}")
        if not items:
            print(f"  {DIM}None detected.{RESET}\n")
            return
        for item in items:
            proc = item["proc"][:24].ljust(24)
            target = f"{item['remote_ip']}:{item['remote_port']}".ljust(22)
            host = f" ({item['rdns']})" if item["rdns"] else ""
            print(f"  {color}{proc}{RESET} {target}{DIM}{host}{RESET}")
            for reason in item["reasons"]:
                print(f"    {YELLOW}-> {reason}{RESET}")
        print()

    render_group("HIGH RISK", RED, high, always_show=True)
    render_group("MEDIUM RISK", YELLOW, medium)
    render_group("LOW RISK", GREEN, low[:10])

    if len(low) > 10:
        print(f"  {DIM}... {len(low) - 10} additional low-risk connections omitted (see HTML report){RESET}\n")


def write_html_report(results: list[dict], timestamp: str, output_path: Path) -> None:
    """Generate a standalone HTML report of all connections with remote endpoints."""
    active = [r for r in results if r["remote_ip"]]
    counts = Counter(r["risk"] for r in active)

    badge_colors = {
        "high": "#ef4444",
        "medium": "#f59e0b",
        "low": "#10b981",
        "info": "#64748b",
    }

    table_rows = []
    for r in active:
        color = badge_colors.get(r["risk"], "#64748b")
        badge = f'<span class="badge" style="background:{color}">{r["risk"].upper()}</span>'
        
        if r["reasons"]:
            reasons_list = "".join(f'<li style="color:{color}">{html.escape(reason)}</li>' for reason in r["reasons"])
        else:
            reasons_list = '<li class="muted">No anomalies</li>'

        rdns_html = f'<div class="rdns">{html.escape(r["rdns"])}</div>' if r["rdns"] else ""

        table_rows.append(f"""
        <tr>
            <td>{badge}</td>
            <td><strong>{html.escape(r["proc"])}</strong></td>
            <td>{html.escape(r["remote_ip"])}{rdns_html}</td>
            <td>{r["remote_port"] or ""}</td>
            <td>{r["local_port"] or ""}</td>
            <td>{html.escape(r["status"])}</td>
            <td><ul>{reasons_list}</ul></td>
        </tr>""")

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Network Traffic Report — {timestamp}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 28px; }}
  h1 {{ font-size: 1.5rem; color: #38bdf8; margin-bottom: 4px; }}
  .meta {{ color: #94a3b8; font-size: 0.875rem; margin-bottom: 24px; }}
  .summary {{ display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 16px 20px; flex: 1; min-width: 140px; border: 1px solid #334155; }}
  .card .num {{ font-size: 1.875rem; font-weight: 700; }}
  .card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 4px; }}
  #search {{ background: #1e293b; border: 1px solid #334155; color: #f8fafc; padding: 10px 14px; border-radius: 6px; margin-bottom: 16px; width: 340px; font-size: 0.9rem; }}
  #search:focus {{ outline: none; border-color: #38bdf8; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
  th {{ background: #0f172a; padding: 12px; text-align: left; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; border-bottom: 1px solid #334155; }}
  td {{ padding: 12px; border-bottom: 1px solid #334155; font-size: 0.875rem; vertical-align: top; }}
  tr:hover td {{ background: #263349; }}
  tr:last-child td {{ border-bottom: none; }}
  td ul {{ padding-left: 16px; }}
  .badge {{ color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; }}
  .rdns {{ color: #94a3b8; font-size: 0.8rem; }}
  .muted {{ color: #64748b; }}
</style>
</head>
<body>
<h1>Network Traffic Report</h1>
<div class="meta">Generated {timestamp}</div>

<div class="summary">
  <div class="card"><div class="num" style="color:#ef4444">{counts["high"]}</div><div class="label">High risk</div></div>
  <div class="card"><div class="num" style="color:#f59e0b">{counts["medium"]}</div><div class="label">Medium risk</div></div>
  <div class="card"><div class="num" style="color:#10b981">{counts["low"]}</div><div class="label">Low risk</div></div>
  <div class="card"><div class="num" style="color:#38bdf8">{len(active)}</div><div class="label">Connections</div></div>
</div>

<input type="text" id="search" placeholder="Filter by process, IP, port...">

<table>
  <thead>
    <tr>
      <th>Risk</th><th>Process</th><th>Remote IP</th><th>Remote Port</th>
      <th>Local Port</th><th>Status</th><th>Findings</th>
    </tr>
  </thead>
  <tbody>{"".join(table_rows)}
  </tbody>
</table>

<script>
document.getElementById('search').addEventListener('input', e => {{
  const q = e.target.value.toLowerCase();
  document.querySelectorAll('tbody tr').forEach(row => {{
    row.style.display = row.textContent.toLowerCase().includes(q) ? '' : 'none';
  }});
}});
</script>
</body>
</html>"""

    output_path.write_text(document, encoding="utf-8")


def now() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def main():
    parser = argparse.ArgumentParser(description="Network Traffic Analyzer")
    parser.add_argument("--monitor", action="store_true", help="keep scanning until Ctrl+C")
    parser.add_argument("--interval", type=int, default=5, help="seconds between scans in monitor mode")
    parser.add_argument("--output", default="network_report.html", help="report filename")
    args = parser.parse_args()

    results = []
    if args.monitor:
        try:
            while True:
                results = scan_connections()
                print(CLEAR, end="")
                print_summary(results, now())
                print(f"{DIM}Refreshing every {args.interval}s, Ctrl+C to stop{RESET}")
                time.sleep(args.interval)
        except KeyboardInterrupt:
            print("\nStopped.")
    else:
        print("Scanning connections...")
        results = scan_connections()
        print_summary(results, now())

    if results:
        # the report goes next to the script unless --output is a full path
        report = Path(__file__).resolve().parent / args.output
        write_html_report(results, now(), report)
        print(f"{GREEN}Report saved to {report}{RESET}")


if __name__ == "__main__":
    main()
