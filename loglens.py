#!/usr/bin/env python3
"""loglens - security-focused analyzer for web access logs and auth logs.
Finds brute-force attempts, scanning behavior, injection probes and error spikes."""
import argparse, json, re, sys, urllib.parse
from collections import Counter, defaultdict

ACCESS = re.compile(
    r'(?P<ip>[\d.:a-fA-F]+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S*)\s+[^"]*"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?')
AUTH_FAIL = re.compile(r'(?P<time>\w+\s+\d+\s+[\d:]+).*(?:Failed password|authentication failure).*from (?P<ip>[\d.]+)')
AUTH_OK = re.compile(r'(?P<time>\w+\s+\d+\s+[\d:]+).*Accepted password.*from (?P<ip>[\d.]+)')

PROBES = {
    "sql_injection": re.compile(r"(union\s+select|or\s+1=1|'\s*or\s*'|sleep\(|benchmark\(|information_schema)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|/proc/self)", re.I),
    "xss_probe": re.compile(r"(<script|%3cscript|javascript:|onerror=|onload=)", re.I),
    "cmd_injection": re.compile(r"(;\s*(cat|ls|id|whoami|wget|curl)\b|\|\s*(nc|bash|sh)\b|`[^`]+`|\$\()", re.I),
    "scanner_ua": re.compile(r"(sqlmap|nikto|nmap|masscan|acunetix|nessus|wpscan|dirbuster|gobuster|nuclei)", re.I),
    "credential_files": re.compile(r"(\.env|\.git/|wp-config|\.aws/|id_rsa|web\.config|phpinfo)", re.I),
}

def analyze(lines):
    st = Counter(); ips = Counter(); uas = Counter(); paths_404 = Counter()
    probe_hits = defaultdict(Counter); fail_by_ip = Counter(); ok_from = set()
    total = 0
    for line in lines:
        total += 1
        m = ACCESS.search(line)
        if m:
            ip, status, path = m["ip"], m["status"], m["path"] or ""
            ips[ip] += 1; st[status[0] + "xx"] += 1
            if m["ua"]: uas[m["ua"]] += 1
            if status == "404": paths_404[path] += 1
            decoded = urllib.parse.unquote(path)
            for name, rx in PROBES.items():
                if rx.search(path) or rx.search(decoded) or (m["ua"] and rx.search(m["ua"])):
                    probe_hits[name][ip] += 1
            continue
        f = AUTH_FAIL.search(line)
        if f: fail_by_ip[f["ip"]] += 1; continue
        a = AUTH_OK.search(line)
        if a: ok_from.add(a["ip"])
    brute = {ip: n for ip, n in fail_by_ip.items() if n >= 5}
    succeeded = sorted(ok_from & set(brute))
    findings = []
    for name, c in sorted(probe_hits.items()):
        for ip, n in c.most_common(5):
            findings.append({"type": name, "ip": ip, "count": n,
                "severity": "high" if n >= 3 else "medium"})
    for ip, n in sorted(brute.items(), key=lambda kv: -kv[1]):
        findings.append({"type": "brute_force", "ip": ip, "failed_logins": n,
            "severity": "critical" if ip in ok_from else "high"})
    return total, st, ips, uas, paths_404, findings, succeeded

def main():
    ap = argparse.ArgumentParser(description="Security analyzer for web and auth logs.")
    ap.add_argument("logfile", nargs="?", default="-", help="Log file path (default: stdin).")
    ap.add_argument("-o", "--output", help="Write JSON report to this file.")
    ap.add_argument("--top", type=int, default=10, help="Rows per top-N table (default 10).")
    args = ap.parse_args()
    fh = sys.stdin if args.logfile == "-" else open(args.logfile, errors="replace")
    total, st, ips, uas, paths_404, findings, succeeded = analyze(fh)

    print(f"[*] Parsed {total} lines")
    print("\n== Status classes ==")
    for k, n in st.most_common(): print(f"  {k}: {n}")
    print("\n== Top client IPs ==")
    for ip, n in ips.most_common(args.top): print(f"  {n:>6}  {ip}")
    if paths_404:
        print("\n== Top 404 targets (possible enumeration) ==")
        for p, n in paths_404.most_common(args.top): print(f"  {n:>6}  {p[:90]}")
    print("\n== Security findings ==")
    if not findings: print("  none detected")
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for f in sorted(findings, key=lambda x: sev_rank.get(x["severity"], 9))[: args.top * 3]:
        extra = f.get("count", f.get("failed_logins", ""))
        print(f"  [{f['severity']:>8}] {f['type']:<18} {f['ip']:<16} x{extra}")
    if succeeded:
        print("\n!! IPs that brute-forced AND later logged in successfully:")
        for ip in succeeded: print(f"  {ip} - rotate credentials and review session history NOW")
    if args.output:
        report = {"lines": total, "status_classes": dict(st),
                  "top_ips": ips.most_common(args.top), "top_user_agents": uas.most_common(args.top),
                  "top_404_paths": paths_404.most_common(args.top), "findings": findings,
                  "brute_force_success_ips": succeeded}
        with open(args.output, "w") as out: json.dump(report, out, indent=2)
        print(f"\n[*] JSON written to {args.output}")
    sys.exit(2 if succeeded else (1 if findings else 0))

if __name__ == "__main__":
    main()
