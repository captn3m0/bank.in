#!/usr/bin/env python3
# Passive-only refresh of the bank.in dataset: subfinder for names, dnsx for plain lookups.
import csv
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SEEDS = ROOT / "seeds"
TLD = "bank.in"
SHARDS = 7
RESOLVERS = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9"
HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+bank\.in$")
FIELDS = ["domain", "first_seen", "delegated", "registered", "created", "signed", "registrant", "nameservers"]
WHOIS_SERVER = "whois.nixiregistry.in"
WHOIS_LIMIT = int(os.environ.get("WHOIS_LIMIT", "300"))
TMP = Path(tempfile.mkdtemp(prefix="bankin-"))


def clean(lines):
    out = set()
    for line in lines:
        name = line.strip().lower().rstrip(".")
        while name.startswith("*."):
            name = name[2:]
        if len(name) <= 253 and HOST_RE.match(name):
            out.add(name)
    return out


def read_names(path):
    if not path.exists():
        return set()
    return clean(path.read_text().splitlines())


def write_names(path, names):
    path.write_text("".join(f"{n}\n" for n in sorted(names)))


def registrable(host):
    return ".".join(host.split(".")[-3:])


def tool(name, args, stem, timeout):
    out = TMP / f"{stem}.out"
    cmd = [name, *args, "-silent", "-o", str(out)]
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        print(f"{stem}: timed out, keeping partial output", file=sys.stderr)
    return out.read_text().splitlines() if out.exists() else []


def subfinder(domains, stem, timeout):
    src = TMP / f"{stem}.in"
    write_names(src, domains)
    args = ["-dL", str(src), "-all", "-timeout", "60", "-max-time", "15"]
    if os.environ.get("SUBFINDER_PROVIDER_CONFIG_FILE"):
        args += ["-pc", os.environ["SUBFINDER_PROVIDER_CONFIG_FILE"]]
    found = clean(tool("subfinder", args, stem, timeout))
    print(f"{stem}: {len(found)} names from {len(domains)} domains")
    return found


def dnsx(names, flags, stem):
    src = TMP / f"{stem}.in"
    write_names(src, names)
    args = ["-l", str(src), *flags, "-json", "-r", RESOLVERS, "-retry", "3", "-t", "50", "-rl", "300"]
    rows = []
    for line in tool("dnsx", args, stem, 3600):
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    return rows


def whois_path(domain):
    return DATA.joinpath(*reversed(domain.split("."))) / "whois.txt"


def whois_query(domain):
    with socket.create_connection((WHOIS_SERVER, 43), timeout=30) as sock:
        sock.sendall(domain.encode() + b"\r\n")
        chunks = []
        while chunk := sock.recv(4096):
            chunks.append(chunk)
    text = b"".join(chunks).decode("utf-8", "replace")
    return normalize_whois(text)


def normalize_whois(text):
    # Drop the query timestamp and boilerplate, and order repeated keys, so files only change with the record.
    body = text.replace("\r\n", "\n").split(">>> Last update of WHOIS database")[0]
    lines = [line.rstrip() for line in body.strip().splitlines()]
    out, i = [], 0
    while i < len(lines):
        key = lines[i].split(":", 1)[0]
        j = i
        while j < len(lines) and lines[j].split(":", 1)[0] == key:
            j += 1
        out += sorted(lines[i:j], key=str.lower) if j - i > 1 else lines[i:j]
        i = j
    return "\n".join(out) + "\n"


def refresh_whois(candidates, day):
    ordered = sorted(candidates)
    missing = [d for d in ordered if not whois_path(d).exists()]
    due = [d for i, d in enumerate(ordered) if i % SHARDS == day % SHARDS and d not in missing]
    done = failures = 0
    for domain in (missing + due)[:WHOIS_LIMIT]:
        try:
            text = whois_query(domain)
        except OSError:
            text = ""
        path = whois_path(domain)
        if text.startswith("Domain Name:"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        elif "available for registration" in text:
            path.unlink(missing_ok=True)
        else:
            failures += 1
            if failures >= 5:
                print("whois: repeated failures, stopping early", file=sys.stderr)
                break
            continue
        done, failures = done + 1, 0
        time.sleep(1)
    print(f"whois: {done} refreshed, {len(missing)} were missing")


def whois_fields(domain):
    path = whois_path(domain)
    if not path.exists():
        return {"registered": "no"}
    rec = dict(line.split(": ", 1) for line in path.read_text().splitlines() if ": " in line)
    return {
        "registered": "yes",
        "created": rec.get("Creation Date", "")[:10],
        "signed": "yes" if rec.get("DNSSEC") == "signedDelegation" else "no",
        "registrant": rec.get("Registrant Organization", ""),
    }


def main():
    today = datetime.datetime.now(datetime.timezone.utc).date()
    old = {}
    if (DATA / "domains.csv").exists():
        with open(DATA / "domains.csv", newline="") as fh:
            old = {r["domain"]: r for r in csv.DictReader(fh)}
    known = read_names(DATA / "hostnames.txt") | read_names(SEEDS / "hostnames.txt")

    live_domains = sorted(d for d, r in old.items() if r.get("delegated") == "yes")
    shard = [d for i, d in enumerate(live_domains) if i % SHARDS == today.toordinal() % SHARDS]
    found = subfinder([TLD], "subfinder-tld", 1800)
    found |= subfinder(shard, "subfinder-shard", 2400) if shard else set()
    hosts = known | found
    print(f"hostnames: {len(known)} known, {len(hosts - known)} new")

    candidates = {registrable(h) for h in hosts} | read_names(SEEDS / "domains.txt")
    candidates = {d for d in candidates | set(old) if d.count(".") == 2}
    ns = {r["host"]: sorted(n.rstrip(".").lower() for n in r["ns"]) for r in dnsx(candidates, ["-ns"], "dnsx-ns") if r.get("ns")}
    if len(ns) < 0.9 * len(live_domains):
        sys.exit(f"only {len(ns)} of {len(live_domains)} known domains resolved; refusing to write")
    refresh_whois(candidates, today.toordinal())

    with open(DATA / "domains.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, FIELDS, lineterminator="\n")
        writer.writeheader()
        for d in sorted(candidates):
            writer.writerow({
                "domain": d,
                "first_seen": old.get(d, {}).get("first_seen") or today.isoformat(),
                "delegated": "yes" if d in ns else "no",
                **whois_fields(d),
                "nameservers": " ".join(ns.get(d, [])),
            })
    write_names(DATA / "domains.txt", ns)
    write_names(DATA / "hostnames.txt", hosts)
    print(f"domains: {len(ns)} delegated of {len(candidates)}, {len(set(ns) - set(live_domains))} newly delegated")

    live = clean(r["host"] for r in dnsx(hosts, ["-a", "-aaaa", "-cname"], "dnsx-live") if r.get("a") or r.get("aaaa") or r.get("cname"))
    if len(live) < 0.5 * len(read_names(DATA / "hostnames-live.txt")):
        sys.exit(f"only {len(live)} hostnames resolved; refusing to write live list")
    write_names(DATA / "hostnames-live.txt", live)
    print(f"live hostnames: {len(live)} of {len(hosts)}")


if __name__ == "__main__":
    main()
