#!/usr/bin/env python3
# =============================================================================
# scope.py  --  turn a scope CSV into plain-text scope files
# =============================================================================
#
# ROLE IN THE HARNESS
#   First step for every program. new-program.sh runs it on the scope CSV, and
#   scope_guard.py and recon.sh read the files it writes. It can be re-run when
#   the program's scope changes.
#
# USAGE
#   python3 scope.py path/to/scope.csv --out-dir programs/<handle>/scope
#
# INPUT
#   HackerOne export format. Scope lists from other platforms work if converted
#   to the same columns: identifier, asset_type, eligible_for_submission, and
#   optionally instruction.
#
# OUTPUT FILES (sorted, one entry per line; hosts are lowercased, while
# other_assets.txt and asset_notes.txt keep the original case)
#   domains.txt        exact hosts.  "app.example.com" means ONLY that host.
#                      A URL asset is reduced to its host, so a path such as
#                      https://app.example.com/shop/ puts the whole host in
#                      scope.
#   wildcards.txt      wildcard roots. "example.com" here means *.example.com
#                      (its subdomains). The apex is in scope only if it is
#                      also listed in domains.txt.
#   ips.txt            IPs and CIDR ranges. The scope guard allows them;
#                      recon.sh does not scan them.
#   out_of_scope.txt   assets the program marks NOT eligible. Written as
#                      "host", "*.root" or CIDR. The scope guard checks these
#                      first, so they override any wildcard.
#   other_assets.txt   anything that is not a web host/IP (source code, mobile
#                      apps, "OTHER", odd wildcard shapes). Review by hand;
#                      nothing in here is tested automatically.
#   asset_notes.txt    the program's per-asset "instruction" text, e.g.
#                      "use header X" or "staging only". Read it.
# =============================================================================

import argparse          # command-line arguments
import csv               # CSV parsing
import ipaddress         # IP/CIDR validation and range -> CIDR conversion
import re                # regular expressions
import sys               # exit codes and stderr
from pathlib import Path             # file paths
from urllib.parse import urlsplit    # extract the host from a URL

# Values that mean "yes" in eligibility columns. Anything else means "no".
TRUTHY = {"1", "true", "yes", "y", "on", "t", "allowed", "in-scope", "in scope", "eligible"}

# Recognized column names (compared in lowercase). The first non-empty
# identifier column wins. HackerOne's export uses "identifier".
ID_KEYS = ("identifier", "asset_identifier", "url", "hostname", "asset", "target")
ELIGIBLE_KEYS = ("eligible_for_submission", "in_scope", "submission_allowed")
TYPE_KEYS = ("asset_type", "type")
NOTE_KEYS = ("instruction", "instructions", "description")

# Asset types (HackerOne export values) reachable by hostname or IP.
# Everything else (SOURCE_CODE, GOOGLE_PLAY_APP_ID, APPLE_STORE_APP_ID,
# DOWNLOADABLE_EXECUTABLES, HARDWARE, SMART_CONTRACT, AI_MODEL, OTHER, ...)
# goes to other_assets.txt for manual review.
HOST_TYPES = {"URL", "DOMAIN", "API"}
WILDCARD_TYPES = {"WILDCARD"}
IP_TYPES = {"CIDR", "IP_ADDRESS", "IP"}

# A valid DNS hostname with at least one dot and a letter TLD (or IDN xn--).
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)"                                  # total length limit
    r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"   # "label." repeated
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"            # TLD
)

# "1.2.3.4 - 1.2.3.200", optionally prefixed with "ip range". Groups 1 and 2 are
# the two addresses; the ipaddress module validates them afterwards.
RANGE_RE = re.compile(
    r"^(?:ip\s*range\s*)?(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})$",
    re.I,
)


# Only known "yes" words count, so an unexpected value is treated as out of scope.
def is_truthy(value):
    return str(value).strip().lower() in TRUTHY


def normalize_row(row):
    """Lowercase/strip every header and value so 'Identifier ' == 'identifier'.

    csv.DictReader puts extra unnamed cells under the key None as a list, so
    lists are turned into comma-joined strings.
    """
    clean = {}
    for k, v in row.items():
        key = (k or "").strip().lower()
        if isinstance(v, list):
            v = ",".join(v)
        clean[key] = (v or "").strip()
    return clean


def first_value(row, keys):
    """Return the first non-empty value among the given column names."""
    for k in keys:
        if row.get(k):
            return row[k]
    return ""


def parse_ip_range(text):
    """'a - b' -> list of CIDR strings covering exactly that range, else None."""
    m = RANGE_RE.match(text.strip())
    if not m:
        return None
    try:
        start, end = ipaddress.ip_address(m.group(1)), ipaddress.ip_address(m.group(2))
        if start > end:                       # tolerate reversed ranges
            start, end = end, start
        # summarize_address_range returns the smallest set of CIDRs that
        # exactly covers start..end; ip_entry() writes /32s as bare IPs.
        return [ip_entry(str(n)) for n in ipaddress.summarize_address_range(start, end)]
    except ValueError:
        return None


def ip_entry(text):
    """'10.0.0.5' or '10.0.0.0/24' -> canonical string, else None."""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    # A single address (/32 or /128) is written without the suffix.
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def host_part(token):
    """Pull the host out of 'https://a.b.com:443/x', 'a.b.com/x/*' or 'a.b.com'."""
    t = token.strip().strip("'\"").lower()
    if "://" not in t:
        t = "//" + t            # urlsplit only finds a host after "//"
    try:
        parts = urlsplit(t)
        host = parts.hostname or ""   # strips user@, :port, path, query
    except ValueError:
        return ""
    return host.rstrip(".")


def parse_token(token):
    """Classify ONE identifier.

    Returns a tuple:
      ("exact", host) | ("wildcard", root) | ("net", cidr) | ("manual", text)
    """
    t = token.strip()
    if not t:
        return None

    ip = ip_entry(t)                          # plain IP or CIDR?
    if ip:
        return ("net", ip)

    host = host_part(t)
    if not host:
        return ("manual", t)

    if host.startswith("*."):                 # *.example.com
        root = host[2:]
        if "*" not in root and HOSTNAME_RE.match(root):
            return ("wildcard", root)
        return ("manual", t)                  # e.g. *.*.example.com

    if "*" in host:                           # example.*, api.*.example.com, *example.com
        return ("manual", t)

    if HOSTNAME_RE.match(host):
        return ("exact", host)
    return ("manual", t)                      # com.example.app, junk, etc.


def parse_identifier(raw, asset_type):
    """Turn one CSV cell into a list of parse results, honoring asset_type."""
    raw = raw.strip()
    if not raw:
        return []

    if asset_type and asset_type not in HOST_TYPES | WILDCARD_TYPES | IP_TYPES:
        return [("manual", f"[{asset_type}] {raw}")]   # not a web host/IP asset

    cidrs = parse_ip_range(raw)               # "ip range a - b" (contains spaces)
    if cidrs:
        return [("net", c) for c in cidrs]

    results = []
    for token in re.split(r"[,\s]+", raw):    # "a.com, b.com" -> two tokens
        parsed = parse_token(token)
        if not parsed:
            continue
        kind, value = parsed
        if asset_type in WILDCARD_TYPES and kind == "exact":
            # The program typed WILDCARD but wrote "example.com". The type is
            # the program's explicit statement, so treat it as *.example.com.
            parsed = ("wildcard", value)
        if asset_type in IP_TYPES and kind != "net":
            parsed = ("manual", f"[{asset_type}] {token}")
        results.append(parsed)
    return results


# Write a scope file, sorted so that re-runs produce comparable files.
def write_list(path, items):
    with open(path, "w", encoding="utf-8") as f:
        for item in sorted(items):
            f.write(item + "\n")


# Read the CSV, sort every asset into a bucket, and write one file per bucket.
def main():
    ap = argparse.ArgumentParser(description="Scope CSV (HackerOne export format) -> scope files")
    ap.add_argument("csvfile")
    ap.add_argument("--out-dir", default="./scope")
    ap.add_argument(
        "--assume-all-in-scope", action="store_true",
        help="ONLY for CSVs with no eligibility column: treat every row as in scope",
    )
    args = ap.parse_args()

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # In-scope buckets.
    domains, wildcards, nets = set(), set(), set()
    # Out-of-scope entries, written in scope-guard syntax.
    oos = set()
    # Things a human must look at.
    manual, notes = set(), []

    # encoding="utf-8-sig" silently drops a leading BOM if one is present.
    with open(args.csvfile, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        headers = [(h or "").strip().lower() for h in (reader.fieldnames or [])]

        has_eligibility = any(k in headers for k in ELIGIBLE_KEYS)
        if not has_eligibility and not args.assume_all_in_scope:
            # Fail closed: without this column, in and out of scope look alike.
            print("[!] No eligibility column found "
                  f"(looked for: {', '.join(ELIGIBLE_KEYS)}).\n"
                  "    Add that column to the CSV, or pass --assume-all-in-scope "
                  "if every row really is in scope.", file=sys.stderr)
            sys.exit(2)

        for raw_row in reader:
            row = normalize_row(raw_row)
            identifier = first_value(row, ID_KEYS)
            if not identifier:
                continue                       # empty row
            asset_type = first_value(row, TYPE_KEYS).upper()

            # Eligible if ANY eligibility column is truthy (or assumed).
            if has_eligibility:
                eligible = any(is_truthy(row.get(k, "")) for k in ELIGIBLE_KEYS if k in row)
            else:
                eligible = True

            for kind, value in parse_identifier(identifier, asset_type):
                if eligible:
                    if kind == "exact":
                        domains.add(value)
                    elif kind == "wildcard":
                        wildcards.add(value)
                    elif kind == "net":
                        nets.add(value)
                    else:
                        manual.add(value)
                else:
                    if kind == "exact":
                        oos.add(value)
                    elif kind == "wildcard":
                        oos.add("*." + value)
                    elif kind == "net":
                        oos.add(value)
                    else:
                        manual.add(f"OUT-OF-SCOPE: {value}")

            note = first_value(row, NOTE_KEYS)
            if eligible and note:
                # Keep each note on one line so the file stays grep-friendly.
                notes.append(f"{identifier}\t{' '.join(note.split())}")

    # Warn about in-scope exact hosts that an exclusion also covers. The guard
    # will treat them as OUT of scope (exclusions win); a human should confirm.
    conflicts = []
    for host in sorted(domains):
        for rule in oos:
            root = rule[2:] if rule.startswith("*.") else None
            if host == rule or (root and host.endswith("." + root)):
                conflicts.append(f"{host}  (excluded by {rule})")

    write_list(out / "domains.txt", domains)
    write_list(out / "wildcards.txt", wildcards)
    write_list(out / "ips.txt", nets)
    write_list(out / "out_of_scope.txt", oos)
    write_list(out / "other_assets.txt", manual)
    write_list(out / "asset_notes.txt", notes)
    # allow_infra.txt is deliberately NOT touched: it is maintained by hand.

    print(f"[+] Exact hosts:      {len(domains)}")
    print(f"[+] Wildcard roots:   {len(wildcards)}")
    print(f"[+] IPs/CIDRs:        {len(nets)}")
    print(f"[+] Out of scope:     {len(oos)}")
    print(f"[+] Manual review:    {len(manual)}  -> {out / 'other_assets.txt'}")
    print(f"[+] Asset notes:      {len(notes)}  -> {out / 'asset_notes.txt'}")
    for c in conflicts:
        print(f"[!] Conflict, treated as OUT of scope: {c}")


if __name__ == "__main__":
    main()
