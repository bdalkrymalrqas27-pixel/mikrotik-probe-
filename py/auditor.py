#!/usr/bin/env python3
import argparse
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

DEFAULT_PORTS = "8728,8729,8291,22,80,443"


def ping_host(host: str, timeout_sec: int) -> bool:
    try:
        res = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout_sec), host],
            capture_output=True,
            text=True,
            timeout=timeout_sec + 2,
        )
        return res.returncode == 0
    except OSError:
        return False


def run_cpp_scanner(binary: pathlib.Path, host: str, ports: str, timeout_ms: int) -> list[dict]:
    proc = subprocess.run(
        [str(binary), host, ports, str(timeout_ms)],
        capture_output=True,
        text=True,
        timeout=(timeout_ms / 1000.0) * 12 + 5,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "tcp_scan failed")
    return json.loads(proc.stdout)


def evaluate_notes(probes: list[dict]) -> list[str]:
    open_ports = {p["port"] for p in probes if p.get("open")}
    notes = []

    if not open_ports:
        notes.append("no management ports answered; check IP, firewall, or reachability")
        return notes

    if 8728 in open_ports:
        notes.append("8728 (api) is open without TLS; prefer 8729 behind a VPN or IP allowlist")
    if 8291 in open_ports:
        notes.append("8291 (winbox) is reachable; verify access is restricted to admin subnets")
    if 80 in open_ports and 443 not in open_ports:
        notes.append("http (80) is open while https (443) is closed")
    return notes


def main() -> int:
    parser = argparse.ArgumentParser(description="MikroTik reachability auditor (C++ + Python)")
    parser.add_argument("host", help="Router IP or hostname (authorized targets only)")
    parser.add_argument("--ports", default=DEFAULT_PORTS)
    parser.add_argument("--timeout-ms", type=int, default=1500)
    parser.add_argument("--out", default="report.json")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    binary = repo_root / "cpp" / "tcp_scan"
    if not binary.exists():
        print("missing cpp/tcp_scan; run: make -C cpp", file=sys.stderr)
        return 2

    reachable_icmp = ping_host(args.host, max(1, args.timeout_ms // 1000))
    probes = run_cpp_scanner(binary, args.host, args.ports, args.timeout_ms)
    notes = evaluate_notes(probes)

    report = {
        "target": args.host,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "icmp_ok": reachable_icmp,
        "probes": probes,
        "notes": notes,
    }

    out_path = pathlib.Path(args.out)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"target={args.host} icmp={reachable_icmp} open={[p['port'] for p in probes if p['open']]}")
    for n in notes:
        print(f" - {n}")
    print(f"saved: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
