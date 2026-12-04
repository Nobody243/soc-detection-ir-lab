#!/usr/bin/env python3
"""
Synthetic "Bahria portal" authentication log generator.

ITC411 Project 4 - SOC, Threat Detection & Incident Response (Bahria E-8 case study).

EVERYTHING THIS SCRIPT WRITES IS SIMULATED. No real Bahria users, hosts or
addresses are used:
  * usernames are obviously fake ("sim.student017", "sim.staff03")
  * normal clients come from a made-up campus range (10.8.0.0/16)
  * "attackers" come from RFC 5737 documentation ranges, which are never
    routed on the real internet (203.0.113.0/24, 198.51.100.0/24)
  * every event carries "simulated": true

Each event is one JSON object per line, which the Wazuh agent reads with
<log_format>json</log_format>.

Usage (PowerShell):
  python bahria_portal_loggen.py                 # run live: normal traffic + occasional brute-force bursts
  python bahria_portal_loggen.py --count 50      # write 50 normal events and exit
  python bahria_portal_loggen.py --attack        # write ONE brute-force burst now and exit (live demo)
  python bahria_portal_loggen.py --attack --compromise   # burst that ends in a successful login

Uses only the Python standard library, so it runs on any machine with Python 3.8+.
"""

import argparse
import datetime as dt
import json
import pathlib
import random
import sys
import time

DEFAULT_OUT = r"C:\SOCLab\logs\bahria-portal.json"

STUDENTS = [f"sim.student{n:03d}" for n in range(1, 121)]
STAFF = [f"sim.staff{n:02d}" for n in range(1, 16)]
USERS = STUDENTS + STAFF

ATTACKER_NETS = ["203.0.113.", "198.51.100."]  # RFC 5737 documentation ranges
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0",
    "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1) Safari/605.1",
]
ATTACK_AGENT = "python-requests/2.32"


def now_iso() -> str:
    """Local time with UTC offset, e.g. 2026-12-04T20:15:03+05:00."""
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def campus_ip() -> str:
    return f"10.8.{random.randint(1, 30)}.{random.randint(10, 250)}"


def attacker_ip() -> str:
    return random.choice(ATTACKER_NETS) + str(random.randint(2, 254))


def make_event(event: str, user: str, src_ip: str, agent: str, reason: str = "") -> dict:
    record = {
        "ts": now_iso(),
        "src": "bahria-cms",
        "event": event,
        "user": user,
        "src_ip": src_ip,
        "campus": "E-8",
        "user_agent": agent,
        "simulated": True,
    }
    if reason:
        record["reason"] = reason
    return record


def normal_event() -> dict:
    """Mostly successful logins; a few honest typos."""
    user = random.choice(USERS)
    if random.random() < 0.07:
        return make_event("login_failed", user, campus_ip(), random.choice(USER_AGENTS), "bad_password")
    return make_event("login_success", user, campus_ip(), random.choice(USER_AGENTS))


class Writer:
    def __init__(self, path: str, quiet: bool):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.quiet = quiet

    def write(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":"))
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")
        if not self.quiet:
            print(line, flush=True)


def brute_force_burst(out: Writer, compromise: bool, attempts: int = 0) -> None:
    """One attacker IP hammering one account: 12-25 failures inside ~20 seconds."""
    ip = attacker_ip()
    victim = random.choice(STAFF)
    attempts = attempts or random.randint(12, 25)
    print(f"[SIMULATED ATTACK] brute force: {attempts} failed logins for {victim} from {ip}",
          file=sys.stderr, flush=True)
    for _ in range(attempts):
        out.write(make_event("login_failed", victim, ip, ATTACK_AGENT, "bad_password"))
        time.sleep(random.uniform(0.3, 1.2))
    if compromise:
        time.sleep(1.5)
        out.write(make_event("login_success", victim, ip, ATTACK_AGENT))
        print(f"[SIMULATED ATTACK] account {victim} 'compromised' from {ip}", file=sys.stderr, flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Synthetic Bahria portal auth log generator (simulated data only).")
    ap.add_argument("--out", default=DEFAULT_OUT, help=f"log file to append to (default: {DEFAULT_OUT})")
    ap.add_argument("--count", type=int, default=0, help="write N normal events quickly, then exit")
    ap.add_argument("--attack", action="store_true", help="write one brute-force burst now, then exit")
    ap.add_argument("--compromise", action="store_true", help="with --attack: end the burst with a successful login")
    ap.add_argument("--attempts", type=int, default=0, help="with --attack: number of failed logins (default 12-25)")
    ap.add_argument("--min-gap", type=float, default=1.0, help="live mode: min seconds between normal events")
    ap.add_argument("--max-gap", type=float, default=5.0, help="live mode: max seconds between normal events")
    ap.add_argument("--burst-every", type=float, default=240.0,
                    help="live mode: average seconds between brute-force bursts (0 = never)")
    ap.add_argument("--quiet", action="store_true", help="do not echo events to the console")
    args = ap.parse_args()

    out = Writer(args.out, args.quiet)

    if args.attack:
        brute_force_burst(out, args.compromise, args.attempts)
        return 0

    if args.count:
        for _ in range(args.count):
            out.write(normal_event())
            time.sleep(0.05)
        return 0

    print(f"Writing simulated portal logs to {out.path} - press Ctrl+C to stop.", file=sys.stderr, flush=True)
    next_burst = time.time() + random.uniform(0.5, 1.5) * args.burst_every if args.burst_every else None
    try:
        while True:
            out.write(normal_event())
            time.sleep(random.uniform(args.min_gap, args.max_gap))
            if next_burst and time.time() >= next_burst:
                brute_force_burst(out, compromise=random.random() < 0.3)
                next_burst = time.time() + random.uniform(0.5, 1.5) * args.burst_every
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
