#!/usr/bin/env python3
# Passive-only refresh of the bank.in dataset: subfinder for names, dnsx for plain lookups.
import csv
import datetime
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SEEDS = ROOT / "seeds"
OUT = ROOT / "out"
TLD = "bank.in"
SHARDS = 7
RESOLVERS = "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9"
HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+bank\.in$")
FIELDS = ["domain", "first_seen", "delegated", "registered", "created", "signed", "registrant", "nameservers"]
WHOIS_SERVER = "whois.nixiregistry.in"
WHOIS_JUNK = ("REDACTED FOR PRIVACY", "Please query the RDDS service")
WHOIS_LIMIT = int(os.environ.get("WHOIS_LIMIT", "450"))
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
    args = ["-dL", str(src), "-all", "-timeout", "45", "-max-time", "5"]
    if os.environ.get("SUBFINDER_PROVIDER_CONFIG_FILE"):
        args += ["-pc", os.environ["SUBFINDER_PROVIDER_CONFIG_FILE"]]
    found = clean(tool("subfinder", args, stem, timeout))
    print(f"{stem}: {len(found)} names from {len(domains)} domains")
    return found


def dnsx(names, flags, stem, timeout=1800):
    src = TMP / f"{stem}.in"
    write_names(src, names)
    args = ["-l", str(src), *flags, "-json", "-r", RESOLVERS, "-retry", "4", "-t", "50", "-rl", "150"]
    rows = []
    for line in tool("dnsx", args, stem, timeout):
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
    lines = [line.rstrip() for line in body.strip().splitlines() if not any(junk in line for junk in WHOIS_JUNK)]
    out, i = [], 0
    while i < len(lines):
        key = lines[i].split(":", 1)[0]
        j = i
        while j < len(lines) and lines[j].split(":", 1)[0] == key:
            j += 1
        out += sorted(lines[i:j], key=str.lower) if j - i > 1 else lines[i:j]
        i = j
    return "\n".join(out) + "\n"


def load_domains():
    if not (DATA / "domains.csv").exists():
        return {}
    with open(DATA / "domains.csv", newline="") as fh:
        return {r["domain"]: r for r in csv.DictReader(fh)}


def today():
    return datetime.datetime.now(datetime.timezone.utc).date()


def discover(index, count):
    delegated = sorted(d for d, r in load_domains().items() if r.get("delegated") == "yes")
    due = [d for i, d in enumerate(delegated) if i % SHARDS == today().toordinal() % SHARDS]
    found = subfinder([TLD], "subfinder-tld", 900) if index == 0 else set()
    mine = due[index::count]
    found |= subfinder(mine, f"subfinder-{index}", 1500) if mine else set()
    OUT.mkdir(exist_ok=True)
    write_names(OUT / f"names-{index}.txt", found)


def refresh_whois(index, count):
    ordered = sorted(set(load_domains()) | read_names(SEEDS / "domains.txt"))
    missing = [d for d in ordered if not whois_path(d).exists()]
    day = today().toordinal()
    due = [d for i, d in enumerate(ordered) if i % SHARDS == day % SHARDS and d not in missing]
    available, done, failures = set(), 0, 0
    for domain in (missing + due)[index::count][:WHOIS_LIMIT]:
        try:
            text = whois_query(domain)
        except OSError:
            text = ""
        if text.startswith("Domain Name:"):
            path = OUT / whois_path(domain).relative_to(DATA)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        elif "available for registration" in text:
            available.add(domain)
        else:
            failures += 1
            if failures >= 5:
                print("whois: repeated failures, stopping early", file=sys.stderr)
                break
            continue
        done, failures = done + 1, 0
        time.sleep(1)
    OUT.mkdir(exist_ok=True)
    write_names(OUT / f"available-{index}.txt", available)
    print(f"whois shard {index}: {done} fetched, {len(available)} unregistered")


def dig(*args):
    cmd = ["dig", "+time=3", "+tries=2", *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=False).stdout


def delegation(domain, servers):
    # Non-recursive query to the bank.in servers: the referral is the registry's own delegation.
    for attempt in range(3):
        server = servers[(hash(domain) + attempt) % len(servers)]
        text = dig("+norec", "+noall", "+comments", "+authority", "+answer", "NS", domain, f"@{server}")
        if "status: NXDOMAIN" in text:
            return []
        if "status: NOERROR" in text:
            rows = [line.split() for line in text.splitlines() if not line.startswith(";")]
            return sorted(r[4].rstrip(".").lower() for r in rows if len(r) == 5 and r[3] == "NS" and r[0].rstrip(".").lower() == domain)
    return None


def delegations(domains):
    servers = [ip for name in dig("+short", "NS", TLD).split() for ip in dig("+short", "A", name).split()[:1]]
    if domains and not servers:
        sys.exit("could not find the bank.in nameservers")
    with ThreadPoolExecutor(10) as pool:
        answers = pool.map(lambda d: delegation(d, servers), sorted(domains))
    return dict(zip(sorted(domains), answers))


def parse_live(rows):
    return clean(r["host"] for r in rows if r.get("a") or r.get("aaaa"))


def resolve(index, count):
    hosts = set(sorted(read_names(DATA / "hostnames.txt") | read_names(SEEDS / "hostnames.txt"))[index::count])
    live = set()
    # Two passes: the second re-asks only for names that got no answer, to ride out resolver throttling.
    for attempt in (1, 2):
        live |= parse_live(dnsx(hosts - live, ["-a", "-aaaa"], f"dnsx-live-{index}-{attempt}", 120))
        print(f"resolve shard {index} pass {attempt}: {len(live)} of {len(hosts)} hostnames")
    answers = delegations(sorted(load_domains())[index::count])
    print(f"resolve shard {index}: {sum(a is None for a in answers.values())} of {len(answers)} delegation lookups failed")
    OUT.mkdir(exist_ok=True)
    write_names(OUT / f"live-{index}.txt", live)
    (OUT / f"ns-{index}.json").write_text(json.dumps(answers, sort_keys=True))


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


def merge():
    old = load_domains()
    known = read_names(DATA / "hostnames.txt") | read_names(SEEDS / "hostnames.txt")
    hosts = set(known)
    for path in OUT.glob("names-*.txt"):
        hosts |= read_names(path)
    print(f"hostnames: {len(known)} known, {len(hosts - known)} new")
    if (OUT / "in").exists():
        shutil.copytree(OUT / "in", DATA / "in", dirs_exist_ok=True)
    for path in OUT.glob("available-*.txt"):
        for domain in read_names(path):
            whois_path(domain).unlink(missing_ok=True)

    candidates = {registrable(h) for h in hosts} | read_names(SEEDS / "domains.txt")
    candidates = {d for d in candidates | set(old) if d.count(".") == 2}
    live = set()
    for path in OUT.glob("live-*.txt"):
        live |= read_names(path)
    was_live = read_names(DATA / "hostnames-live.txt")
    live |= parse_live(dnsx((hosts - known - live) | (was_live - live), ["-a", "-aaaa"], "dnsx-live"))
    if len(live) < 0.5 * len(was_live):
        sys.exit(f"only {len(live)} hostnames resolved; refusing to write")

    answers = {}
    for path in OUT.glob("ns-*.json"):
        answers.update(json.loads(path.read_text()))
    answers.update(delegations({d for d in candidates if answers.get(d) is None}))
    unknown = [d for d, a in answers.items() if a is None]
    if len(unknown) > 0.05 * len(candidates):
        sys.exit(f"{len(unknown)} of {len(candidates)} delegation lookups failed; refusing to write")
    # A lookup that failed keeps yesterday's value instead of flipping the row.
    ns = {d: a if a is not None else old.get(d, {}).get("nameservers", "").split() for d, a in answers.items()}
    ns = {d: a for d, a in ns.items() if a}
    registered = set(ns) | {d for d in candidates if whois_path(d).exists()}

    with open(DATA / "domains.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, FIELDS, lineterminator="\n")
        writer.writeheader()
        for d in sorted(candidates):
            writer.writerow({
                "domain": d,
                "first_seen": old.get(d, {}).get("first_seen") or today().isoformat(),
                "delegated": "yes" if d in ns else "no",
                **whois_fields(d),
                "nameservers": " ".join(ns.get(d, [])),
            })
    write_names(DATA / "domains.txt", registered)
    write_names(DATA / "hostnames.txt", hosts)
    write_names(DATA / "hostnames-live.txt", live)
    print(f"domains: {len(registered)} registered, {len(ns)} delegated, {len(candidates)} candidates")
    print(f"live hostnames: {len(live)} of {len(hosts)}")


def main():
    # Usage: update.py [discover|whois|resolve INDEX COUNT] | merge | (nothing: run every stage in one process)
    stage = sys.argv[1] if len(sys.argv) > 1 else "all"
    index, count = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 else (0, 1)
    if stage in ("discover", "all"):
        discover(index, count)
    if stage in ("whois", "all"):
        refresh_whois(index, count)
    if stage == "resolve":
        resolve(index, count)
    if stage in ("merge", "all"):
        merge()


if __name__ == "__main__":
    main()
