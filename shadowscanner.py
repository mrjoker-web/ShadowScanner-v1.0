#!/usr/bin/env python3
# ============================================================
#   _____ _               _               ___
#  / ____| |             | |             / _ \
# | (___ | |__   __ _  __| | _____      | | | |
#  \___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / / | | |
#  ____) | | | | (_| | (_| | (_) \ V  V /| |_| |
# |_____/|_| |_|\__,_|\__,_|\___/ \_/\_/  \___/
#
#  ShadowScanner v1.0 — by Mr Joker | Shadow Suite
#  Port Scanner · Banner Grabbing · OS Detection · HTTP Analysis
# ============================================================

import socket
import struct
import sys
import json
import argparse
import concurrent.futures
import ipaddress
import time
import re
import os
from datetime import datetime

try:
    import urllib.request
    import urllib.error
    import ssl
except ImportError:
    pass

# ── ANSI Colors ──────────────────────────────────────────────
class C:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    RESET   = '\033[0m'

    @staticmethod
    def disable():
        C.RED = C.GREEN = C.YELLOW = C.BLUE = ''
        C.MAGENTA = C.CYAN = C.WHITE = C.BOLD = C.DIM = C.RESET = ''

# ── Banner ───────────────────────────────────────────────────
BANNER = f"""
{C.RED}{C.BOLD}
  ██████  ██░ ██  ▄▄▄      ▓█████▄  ▒█████   █     █░
▒██    ▒ ▓██░ ██▒▒████▄    ▒██▀ ██▌▒██▒  ██▒▓█░ █ ░█░
░ ▓██▄   ▒██▀▀██░▒██  ▀█▄  ░██   █▌▒██░  ██▒▒█░ █ ░█
  ▒   ██▒░▓█ ░██ ░██▄▄▄▄██ ░▓█▄   ▌▒██   ██░░█░ █ ░█
▒██████▒▒░▓█▒░██▓ ▓█   ▓██▒░▒████▓ ░ ████▓▒░░░██▒██▓
▒ ▒▓▒ ▒ ░ ▒ ░░▒░▒ ▒▒   ▓▒█░ ▒▒▓  ▒ ░ ▒░▒░▒░ ░ ▓░▒ ▒
{C.YELLOW}  ███████  ██████   █████  ███    ██ ███    ██ ███████ ██████
  ██      ██      ██   ██ ████   ██ ████   ██ ██      ██   ██
  ███████ ██      ███████ ██ ██  ██ ██ ██  ██ █████   ██████
       ██ ██      ██   ██ ██  ██ ██ ██  ██ ██ ██      ██   ██
  ███████  ██████ ██   ██ ██   ████ ██   ████ ███████ ██   ██{C.RESET}

{C.DIM}  v1.0 · Shadow Suite · by Mr Joker · github.com/mrjoker-web{C.RESET}
{C.DIM}  ⚠  Use only on systems you own or have written permission to test.{C.RESET}
"""

# ── Known Ports / Services ───────────────────────────────────
COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
    53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPCBind',
    135: 'MSRPC', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS',
    445: 'SMB', 993: 'IMAPS', 995: 'POP3S', 1723: 'PPTP',
    3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC',
    6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
    8888: 'Jupyter', 27017: 'MongoDB',
}

TOP_PORTS = list(COMMON_PORTS.keys()) + [
    20, 69, 79, 88, 119, 123, 161, 162, 179, 194,
    389, 500, 514, 515, 543, 544, 636, 873, 1080,
    1194, 1433, 1521, 2049, 2181, 2375, 2376, 4444,
    4848, 5000, 5601, 6000, 6443, 7001, 7080, 7443,
    8000, 8008, 8081, 8082, 8083, 8161, 8500, 8983,
    9000, 9090, 9200, 9300, 9418, 9999, 10000, 11211,
]
TOP_PORTS = sorted(set(TOP_PORTS))

# ── OS Fingerprint Hints ─────────────────────────────────────
OS_TTL_HINTS = {
    range(60, 65):   'Linux / Android',
    range(125, 129): 'Windows',
    range(253, 256): 'Solaris / AIX',
    range(63, 65):   'macOS / iOS',
}

OS_BANNER_HINTS = [
    (r'ubuntu|debian|kali|centos|fedora|arch|linux', 'Linux'),
    (r'windows|microsoft|win32|iis', 'Windows'),
    (r'darwin|macos|apple', 'macOS'),
    (r'freebsd|openbsd|netbsd', 'BSD'),
    (r'cisco|juniper|routeros', 'Network Device'),
    (r'android', 'Android'),
]

# ── Helper: print with prefix ─────────────────────────────────
def log(msg, level='info'):
    prefix = {
        'info':    f'{C.CYAN}[*]{C.RESET}',
        'ok':      f'{C.GREEN}[+]{C.RESET}',
        'warn':    f'{C.YELLOW}[!]{C.RESET}',
        'err':     f'{C.RED}[-]{C.RESET}',
        'section': f'{C.MAGENTA}{C.BOLD}[>]{C.RESET}',
    }.get(level, '[?]')
    print(f'  {prefix} {msg}')

def separator(title=''):
    width = 60
    if title:
        pad = (width - len(title) - 2) // 2
        print(f'\n{C.DIM}{"─" * pad} {C.BOLD}{C.WHITE}{title}{C.RESET}{C.DIM} {"─" * pad}{C.RESET}')
    else:
        print(f'{C.DIM}{"─" * width}{C.RESET}')

# ── 1. PORT SCANNER ──────────────────────────────────────────
def scan_port(host, port, timeout):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return port, result == 0
    except Exception:
        return port, False

def port_scan(host, ports, timeout=1, threads=100):
    separator('PORT SCAN')
    log(f'Scanning {len(ports)} ports on {C.BOLD}{host}{C.RESET} ...', 'info')
    open_ports = []
    start = time.time()

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, host, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            port, is_open = future.result()
            if is_open:
                service = COMMON_PORTS.get(port, 'unknown')
                open_ports.append({'port': port, 'service': service, 'state': 'open'})

    open_ports.sort(key=lambda x: x['port'])
    elapsed = round(time.time() - start, 2)

    if not open_ports:
        log('No open ports found.', 'warn')
    else:
        print(f'\n  {C.BOLD}{"PORT":<8} {"STATE":<10} {"SERVICE"}{C.RESET}')
        separator()
        for p in open_ports:
            port_str  = f'{C.GREEN}{p["port"]}/tcp{C.RESET}'
            state_str = f'{C.GREEN}open{C.RESET}'
            svc_str   = f'{C.CYAN}{p["service"]}{C.RESET}'
            print(f'  {port_str:<20} {state_str:<18} {svc_str}')

    log(f'Done in {elapsed}s — {C.GREEN}{len(open_ports)} open{C.RESET} / {len(ports)} scanned', 'ok')
    return open_ports

# ── 2. BANNER GRABBING ───────────────────────────────────────
BANNER_PROBES = {
    21:  b'',
    22:  b'',
    23:  b'',
    25:  b'EHLO shadow\r\n',
    80:  b'HEAD / HTTP/1.0\r\n\r\n',
    110: b'',
    143: b'',
    443: b'HEAD / HTTP/1.0\r\n\r\n',
    3306: b'',
    5432: b'',
    6379: b'INFO\r\n',
}

def grab_banner(host, port, timeout=3):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        probe = BANNER_PROBES.get(port, b'')
        if probe:
            sock.send(probe)

        banner = sock.recv(1024).decode('utf-8', errors='replace').strip()
        sock.close()
        return banner[:300] if banner else None
    except Exception:
        return None

def banner_grab(host, open_ports):
    separator('BANNER GRABBING')
    results = {}
    for p in open_ports:
        port = p['port']
        log(f'Grabbing banner on port {C.BOLD}{port}{C.RESET} ...', 'info')
        banner = grab_banner(host, port)
        if banner:
            clean = banner.replace('\n', ' ').replace('\r', '')[:120]
            print(f'    {C.YELLOW}↳ {C.RESET}{C.DIM}{clean}{C.RESET}')
            results[port] = banner
        else:
            log(f'No banner on port {port}', 'warn')
    return results

# ── 3. OS DETECTION ──────────────────────────────────────────
def get_ttl(host):
    """Try to get TTL via raw ping (Linux only, needs root) or fallback."""
    try:
        import subprocess
        result = subprocess.run(
            ['ping', '-c', '1', '-W', '2', host],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r'ttl[=:](\d+)', result.stdout, re.IGNORECASE)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return None

def detect_os(host, banners):
    separator('OS DETECTION')
    os_hints = []

    # TTL-based hint
    ttl = get_ttl(host)
    if ttl:
        log(f'TTL detected: {C.BOLD}{ttl}{C.RESET}', 'info')
        for ttl_range, os_name in OS_TTL_HINTS.items():
            if ttl in ttl_range:
                os_hints.append((os_name, 'TTL fingerprint'))
                break

    # Banner-based hint
    all_banners = ' '.join(banners.values()).lower()
    for pattern, os_name in OS_BANNER_HINTS:
        if re.search(pattern, all_banners, re.IGNORECASE):
            os_hints.append((os_name, 'Banner analysis'))
            break

    if os_hints:
        for os_name, method in os_hints:
            log(f'Likely OS: {C.GREEN}{C.BOLD}{os_name}{C.RESET} {C.DIM}(via {method}){C.RESET}', 'ok')
    else:
        log('Could not determine OS — insufficient data', 'warn')

    return os_hints

# ── 4. HTTP HEADER ANALYSIS ──────────────────────────────────
SECURITY_HEADERS = {
    'Strict-Transport-Security': ('HSTS',        'critical'),
    'Content-Security-Policy':   ('CSP',         'critical'),
    'X-Frame-Options':           ('Clickjacking', 'high'),
    'X-Content-Type-Options':    ('MIME sniff',  'medium'),
    'Referrer-Policy':           ('Referrer',    'medium'),
    'Permissions-Policy':        ('Permissions', 'low'),
    'X-XSS-Protection':          ('XSS Filter',  'low'),
    'Server':                    ('Server info', 'info'),
    'X-Powered-By':              ('Tech info',   'info'),
}

SEV_COLOR = {
    'critical': C.RED,
    'high':     C.YELLOW,
    'medium':   C.MAGENTA,
    'low':      C.CYAN,
    'info':     C.DIM,
}

def fetch_headers(host, port, use_ssl=False, timeout=5):
    try:
        ctx = ssl.create_default_context() if use_ssl else None
        if use_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        scheme = 'https' if use_ssl else 'http'
        url = f'{scheme}://{host}:{port}/'
        req = urllib.request.Request(url, headers={'User-Agent': 'ShadowScanner/1.0'})

        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return dict(resp.headers), resp.status
    except Exception as e:
        return None, None

def analyze_http(host, open_ports):
    separator('HTTP HEADER ANALYSIS')
    http_ports = [p['port'] for p in open_ports if p['service'] in ('HTTP', 'HTTPS', 'HTTP-Alt', 'HTTPS-Alt')]

    if not http_ports:
        log('No HTTP/HTTPS ports found — skipping header analysis', 'warn')
        return {}

    all_results = {}

    for port in http_ports:
        use_ssl = port in (443, 8443)
        log(f'Analysing headers on port {C.BOLD}{port}{C.RESET} ...', 'info')
        headers, status = fetch_headers(host, port, use_ssl=use_ssl)

        if not headers:
            # retry with opposite SSL
            headers, status = fetch_headers(host, port, use_ssl=not use_ssl)

        if not headers:
            log(f'Could not connect to port {port}', 'err')
            continue

        log(f'HTTP {C.GREEN}{status}{C.RESET} — Analysing {len(headers)} headers', 'ok')
        print()

        findings = []

        # Check security headers present/missing
        for header, (label, sev) in SECURITY_HEADERS.items():
            val = headers.get(header)
            color = SEV_COLOR.get(sev, C.RESET)
            if val:
                print(f'    {C.GREEN}✓{C.RESET}  {C.BOLD}{header}{C.RESET}: {C.DIM}{val[:80]}{C.RESET}')
                findings.append({'header': header, 'value': val, 'status': 'present', 'severity': sev})
            else:
                if sev in ('critical', 'high', 'medium'):
                    print(f'    {color}✗{C.RESET}  {color}{header}{C.RESET} {C.DIM}— MISSING ({label} protection){C.RESET}')
                    findings.append({'header': header, 'value': None, 'status': 'missing', 'severity': sev})

        all_results[port] = {'status': status, 'headers': dict(headers), 'findings': findings}

    return all_results

# ── RESOLVE HOST ─────────────────────────────────────────────
def resolve_host(target):
    try:
        ipaddress.ip_address(target)
        return target, target
    except ValueError:
        try:
            ip = socket.gethostbyname(target)
            return target, ip
        except socket.gaierror:
            print(f'{C.RED}[!] Cannot resolve host: {target}{C.RESET}')
            sys.exit(1)

# ── SUMMARY ──────────────────────────────────────────────────
def print_summary(target, ip, open_ports, banners, os_hints, http_results):
    separator('SUMMARY')
    print(f'\n  {C.BOLD}Target:{C.RESET}     {C.CYAN}{target}{C.RESET} ({ip})')
    print(f'  {C.BOLD}Scan time:{C.RESET}  {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    print(f'  {C.BOLD}Open ports:{C.RESET} {C.GREEN}{len(open_ports)}{C.RESET}')

    if os_hints:
        print(f'  {C.BOLD}OS guess:{C.RESET}   {C.GREEN}{os_hints[0][0]}{C.RESET}')

    if http_results:
        for port, data in http_results.items():
            missing_critical = [f['header'] for f in data['findings']
                                if f['status'] == 'missing' and f['severity'] in ('critical', 'high')]
            if missing_critical:
                print(f'\n  {C.RED}{C.BOLD}⚠  Port {port} — Missing critical headers:{C.RESET}')
                for h in missing_critical:
                    print(f'     {C.RED}• {h}{C.RESET}')

    print()

# ── JSON EXPORT ──────────────────────────────────────────────
def export_json(target, ip, open_ports, banners, os_hints, http_results, output_file):
    data = {
        'meta': {
            'tool': 'ShadowScanner v1.0',
            'author': 'Mr Joker — github.com/mrjoker-web',
            'target': target,
            'ip': ip,
            'scan_time': datetime.now().isoformat(),
        },
        'open_ports': open_ports,
        'banners': {str(k): v for k, v in banners.items()},
        'os_detection': [{'os': o, 'method': m} for o, m in os_hints],
        'http_analysis': {
            str(k): v for k, v in http_results.items()
        },
    }
    with open(output_file, 'w') as f:
        json.dump(data, f, indent=2)
    log(f'Results saved to {C.GREEN}{output_file}{C.RESET}', 'ok')

# ── CLI ARGS ─────────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        prog='shadowscanner',
        description='ShadowScanner v1.0 — Shadow Suite by Mr Joker',
        formatter_class=argparse.RawTextHelpFormatter,
        epilog='Examples:\n'
               '  python shadowscanner.py scanme.nmap.org\n'
               '  python shadowscanner.py 192.168.1.1 -p 22,80,443\n'
               '  python shadowscanner.py target.com --top-ports --threads 200 -o results.json\n'
               '  python shadowscanner.py target.com --no-color'
    )
    parser.add_argument('target', help='Target hostname or IP address')
    parser.add_argument('-p', '--ports',
        help='Ports to scan (e.g. 22,80,443 or 1-1024). Default: top common ports')
    parser.add_argument('--top-ports', action='store_true',
        help='Scan extended list of top ports')
    parser.add_argument('--full', action='store_true',
        help='Scan all 65535 ports (slow)')
    parser.add_argument('-t', '--timeout', type=float, default=1.0,
        help='Socket timeout in seconds (default: 1.0)')
    parser.add_argument('--threads', type=int, default=100,
        help='Number of concurrent threads (default: 100)')
    parser.add_argument('-o', '--output',
        help='Export results to JSON file')
    parser.add_argument('--no-banner', action='store_true',
        help='Skip banner grabbing')
    parser.add_argument('--no-os', action='store_true',
        help='Skip OS detection')
    parser.add_argument('--no-http', action='store_true',
        help='Skip HTTP header analysis')
    parser.add_argument('--no-color', action='store_true',
        help='Disable colored output')
    return parser.parse_args()

# ── MAIN ─────────────────────────────────────────────────────
def main():
    args = parse_args()

    if args.no_color:
        C.disable()

    print(BANNER)

    # Resolve target
    target, ip = resolve_host(args.target)
    separator('TARGET INFO')
    log(f'Host:   {C.BOLD}{target}{C.RESET}', 'info')
    log(f'IP:     {C.BOLD}{ip}{C.RESET}', 'info')
    log(f'Time:   {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 'info')

    # Build port list
    if args.full:
        ports = list(range(1, 65536))
    elif args.top_ports:
        ports = TOP_PORTS
    elif args.ports:
        ports = []
        for part in args.ports.split(','):
            part = part.strip()
            if '-' in part:
                start, end = part.split('-')
                ports.extend(range(int(start), int(end) + 1))
            else:
                ports.append(int(part))
    else:
        ports = list(COMMON_PORTS.keys())

    # ── Run modules ──
    open_ports  = port_scan(ip, ports, timeout=args.timeout, threads=args.threads)
    banners     = {}
    os_hints    = []
    http_results = {}

    if open_ports:
        if not args.no_banner:
            banners = banner_grab(ip, open_ports)

        if not args.no_os:
            os_hints = detect_os(ip, banners)

        if not args.no_http:
            http_results = analyze_http(ip, open_ports)

    # Summary
    print_summary(target, ip, open_ports, banners, os_hints, http_results)

    # Export
    if args.output:
        export_json(target, ip, open_ports, banners, os_hints, http_results, args.output)

    separator()
    print(f'\n  {C.DIM}ShadowScanner by Mr Joker · Shadow Suite · github.com/mrjoker-web{C.RESET}\n')

if __name__ == '__main__':
    main()
