#!/usr/bin/env bash
# =============================================================================
# recon.sh  --  scope-filtered, rate-limited recon for ONE program
# =============================================================================
#
# ROLE IN THE HARNESS
#   Collects hosts, URLs, parameters and JavaScript into recon/. triage.sh ranks
#   the result, and the surface-analyst agent reads both. No agent is involved
#   here: the same scope and settings always run the same steps.
#
# RUN IT FROM THE PROGRAM FOLDER (the one with scope/ and .claude/ inside):
#   cd programs/<handle>
#   BB_HEADER="<header>" RATE=5 ../../scripts/recon.sh
#
# SETTINGS (environment variables, shown with their defaults)
#   RATE=5            max requests/second for each HTTP tool (httpx, katana,
#                     curl). dnsx queries public resolvers and is not
#                     rate-limited
#   THREADS=10        worker threads for dnsx/httpx (RATE still caps httpx)
#   CRAWL_DEPTH=3     how deep katana follows links
#   BB_HEADER=""      the exact header the program's policy asks for, if any,
#                     e.g. "X-Bug-Bounty: <your-handle>"
#   BURP_PROXY=""     e.g. "http://127.0.0.1:8080" to send active traffic
#                     through Burp so it shows up in proxy history
#   ARCHIVE_EXACT=0   1 = also pull archive URLs for exact hosts (slower)
#   SKIP_ACTIVE=0     1 = no HTTP requests to the target. DNS lookups still
#                     run and may reach the target's name servers
#   HOSTSFILE=0       1 = dnsx also reads /etc/hosts (-hf), for lab
#                     hosts like juice.lab that public DNS can't resolve
#   CLEAN=0           1 = delete ./recon first (otherwise results accumulate)
#   SCOPE_GUARD=...   path to scope_guard.py
#                     (default: ./.claude/hooks/scope_guard.py)
#
# IP and CIDR assets (scope/ips.txt) are not scanned.
#
# DATA FLOW (host and URL lists pass through the scope filter; live.json is raw
# httpx output for hosts that were already filtered)
#   domains.txt + subfinder(wildcards) -> hosts/passive.txt
#   dnsx                               -> hosts/resolved.txt
#   httpx                    (active)  -> hosts/live.json, live_urls.txt
#   katana                   (active)  -> urls/katana.txt
#   gau + waybackurls        (passive) -> urls/archive.txt
#   merge + uro                        -> urls/all.txt
#   URLs with parameters               -> params/params.txt, fuzz_params.txt
#   download .js once        (active)  -> js/files/, js/endpoints.txt,
#                                         params/js_params.txt
# =============================================================================

# -e: stop on the first failing command.  -u: using an unset variable is an
# error (catches typos).  -o pipefail: a pipeline fails if ANY stage fails,
# not only the last one.
set -euo pipefail

# ---- settings (": " followed by "${VAR:-default}" keeps an existing value) --
SCOPE_DIR="${1:-scope}"
RATE="${RATE:-5}"
THREADS="${THREADS:-10}"
CRAWL_DEPTH="${CRAWL_DEPTH:-3}"
BB_HEADER="${BB_HEADER:-}"
BURP_PROXY="${BURP_PROXY:-}"
ARCHIVE_EXACT="${ARCHIVE_EXACT:-0}"
SKIP_ACTIVE="${SKIP_ACTIVE:-0}"
CLEAN="${CLEAN:-0}"
HOSTSFILE="${HOSTSFILE:-0}"
SCOPE_GUARD="${SCOPE_GUARD:-$PWD/.claude/hooks/scope_guard.py}"

# ---- helpers ----------------------------------------------------------------

# Print a timestamped message to stderr (stderr keeps it out of pipelines).
# log is for progress, warn for problems that do not stop the run, and die for
# those that do.
log()  { printf '[%s] [+] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
warn() { printf '[%s] [!] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { warn "$*"; exit 1; }

# grep that treats "no matches" (exit 1) as success but still fails on real
# errors (exit 2, e.g. bad regex). Plain grep would kill the script under
# "set -e -o pipefail" every time a filter happens to match nothing.
g() { grep "$@" || [ "$?" -eq 1 ]; }

# Line count of a file, or 0 if it does not exist.
count() { if [[ -f "$1" ]]; then wc -l < "$1" | tr -d ' '; else echo 0; fi; }

# Keep only in-scope hosts/URLs. Same code the Claude Code hook uses.
in_scope() { python3 "$SCOPE_GUARD" --filter --scope-dir "$SCOPE_DIR"; }

# True if the file exists and is not empty.
has() { [[ -s "$1" ]]; }

# ---- input checks ------------------------------------------------------------

[[ -d "$SCOPE_DIR" ]] || die "Scope folder not found: $SCOPE_DIR (run new-program.sh / scope.py first)"
SCOPE_DIR="$(cd "$SCOPE_DIR" && pwd)"          # make it absolute
[[ -f "$SCOPE_GUARD" ]] || die "scope_guard.py not found at $SCOPE_GUARD (set SCOPE_GUARD=...)"
has "$SCOPE_DIR/domains.txt" || has "$SCOPE_DIR/wildcards.txt" \
    || die "No domains.txt or wildcards.txt entries in $SCOPE_DIR"

# Every external program this script calls.
for tool in subfinder dnsx httpx katana gau waybackurls uro qsreplace anew curl jq python3 timeout; do
    command -v "$tool" >/dev/null 2>&1 || die "Missing dependency: $tool"
done

# Python's "httpx" package also installs an `httpx` command. ProjectDiscovery's
# httpx is the one with -tech-detect; make sure that is the one on PATH.
grep -q -- '-tech-detect' <<<"$(httpx -h 2>&1)" \
    || die "The 'httpx' on PATH is not ProjectDiscovery httpx (pip's httpx shadows it?)"

# Integer check so a typo like RATE=fast fails early instead of mid-run.
[[ "$RATE" =~ ^[0-9]+$ && "$RATE" -gt 0 ]] || die "RATE must be a positive integer"

# ---- shared arguments for active tools ---------------------------------------

# Bash arrays keep "Name: value" as ONE argument despite the space.
HDR=()                                          # header args for httpx/katana/curl
[[ -n "$BB_HEADER" ]] && HDR=(-H "$BB_HEADER")
PXY=()                                          # proxy args for httpx/katana
CURL_PXY=()                                     # curl spells it -x
if [[ -n "$BURP_PROXY" ]]; then
    PXY=(-proxy "$BURP_PROXY")
    CURL_PXY=(-x "$BURP_PROXY")
fi
# NOTE: ${HDR[@]+"${HDR[@]}"} below means "expand the array only if it is set".
# It avoids an "unbound variable" error for empty arrays on older bash
# (macOS ships bash 3.2) while keeping each element as one argument.

# Seconds to wait between curl downloads so curl also respects RATE.
DELAY="$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')"

# ---- output folders ------------------------------------------------------------

R="$PWD/recon"
[[ "$CLEAN" == "1" && -d "$R" ]] && rm -rf "$R"
mkdir -p "$R"/{hosts,urls,params,js/files}

log "Scope: $SCOPE_DIR"
log "Rate limit: $RATE req/s per active tool | header: ${BB_HEADER:-none} | proxy: ${BURP_PROXY:-none}"

# =============================================================================
# 1. Host discovery (passive)
# =============================================================================
log "1/7 Host discovery"

# Start from the exact hosts the program listed.
TMP_HOSTS="$(mktemp)"
trap 'rm -f "$TMP_HOSTS"' EXIT                 # delete the temp file on exit
cat "$SCOPE_DIR/domains.txt" 2>/dev/null > "$TMP_HOSTS" || true

# Enumerate subdomains of wildcard roots (-dL reads the roots from a file,
# -silent prints results only). subfinder only queries passive
# sources (cert transparency, DNS datasets); it sends nothing to the target.
if has "$SCOPE_DIR/wildcards.txt"; then
    subfinder -dL "$SCOPE_DIR/wildcards.txt" -silent >> "$TMP_HOSTS" 2>/dev/null \
        || warn "subfinder returned an error; continuing with what it found"
fi

# Lowercase, dedupe, drop anything out of scope, append new lines only.
# anew appends only lines the file does not have yet and prints them; the output
# is discarded because only the file matters.
tr 'A-Z' 'a-z' < "$TMP_HOSTS" | sort -u | in_scope | anew "$R/hosts/passive.txt" > /dev/null
log "    in-scope hosts: $(count "$R/hosts/passive.txt")"

# =============================================================================
# 2. DNS resolution (queries DNS resolvers, not the target's web servers)
# =============================================================================
log "2/7 DNS resolution"
if has "$R/hosts/passive.txt"; then
    DNSX_HF=()
    [[ "$HOSTSFILE" == "1" ]] && DNSX_HF=(-hf)
    # -duc turns off the update check (also for httpx and katana below).
    # -t sets the number of threads.
    dnsx -l "$R/hosts/passive.txt" -silent -duc -t "$THREADS" \
         ${DNSX_HF[@]+"${DNSX_HF[@]}"} 2>/dev/null \
        | in_scope | anew "$R/hosts/resolved.txt" > /dev/null || warn "dnsx returned an error"
fi
log "    resolving hosts: $(count "$R/hosts/resolved.txt")"

# =============================================================================
# 3. HTTP probing (ACTIVE)
# =============================================================================
if [[ "$SKIP_ACTIVE" != "1" ]] && has "$R/hosts/resolved.txt"; then
    log "3/7 HTTP probing"
    # -json writes one JSON object per host: machine-readable metadata.
    # -sc status code, -title page title, -td technology detection.
    httpx -l "$R/hosts/resolved.txt" -silent -duc -json -sc -title -td \
          -rl "$RATE" -t "$THREADS" \
          ${HDR[@]+"${HDR[@]}"} ${PXY[@]+"${PXY[@]}"} \
          > "$R/hosts/live.json" 2>/dev/null || warn "httpx returned an error"

    # Plain URLs only, one per line (input for katana).
    jq -r '.url // empty' "$R/hosts/live.json" | in_scope | sort -u > "$R/hosts/live_urls.txt"
    # Human-readable view: url [status] [title] [tech1,tech2]
    jq -r '"\(.url) [\(.status_code)] [\(.title // "")] [\((.tech // []) | join(","))]"' \
        "$R/hosts/live.json" > "$R/hosts/live.txt"
    log "    live web services: $(count "$R/hosts/live_urls.txt")"
else
    log "3/7 HTTP probing skipped"
fi

# =============================================================================
# 4. Crawling (ACTIVE)
# =============================================================================
if [[ "$SKIP_ACTIVE" != "1" ]] && has "$R/hosts/live_urls.txt"; then
    log "4/7 Crawling (depth $CRAWL_DEPTH)"
    # -jc   parse JavaScript for more endpoints
    # -fs fqdn  stay on the exact host being crawled (default is the whole
    #           root domain, which may include out-of-scope subdomains)
    # -rl   rate limit; -c 5 concurrent fetchers; -p 2 sites in parallel
    katana -list "$R/hosts/live_urls.txt" -silent -duc -jc -d "$CRAWL_DEPTH" \
           -fs fqdn -rl "$RATE" -c 5 -p 2 \
           ${HDR[@]+"${HDR[@]}"} ${PXY[@]+"${PXY[@]}"} 2>/dev/null \
        | in_scope | anew "$R/urls/katana.txt" > /dev/null || warn "katana returned an error"
    log "    crawled URLs: $(count "$R/urls/katana.txt")"
else
    log "4/7 Crawling skipped"
fi

# =============================================================================
# 5. Archive URLs (passive: queries archive services, not the target)
# =============================================================================
log "5/7 Archive URLs"

# archive_urls <file> <mode>
#   mode "subs":  hosts in <file> are wildcard roots -> include subdomains
#   mode "exact": hosts in <file> are exact hosts    -> that host only
archive_urls() {
    local file="$1" mode="$2" host
    while IFS= read -r host; do
        [[ -z "$host" ]] && continue
        if [[ "$mode" == "subs" ]]; then
            timeout 60s gau --subs "$host" 2>/dev/null || true
            timeout 45s waybackurls "$host" 2>/dev/null || true
        else
            timeout 60s gau "$host" 2>/dev/null || true
            timeout 45s waybackurls -no-subs "$host" 2>/dev/null || true
        fi
    done < "$file"
}

{
    has "$SCOPE_DIR/wildcards.txt" && archive_urls "$SCOPE_DIR/wildcards.txt" subs
    [[ "$ARCHIVE_EXACT" == "1" ]] && has "$SCOPE_DIR/domains.txt" \
        && archive_urls "$SCOPE_DIR/domains.txt" exact
    true   # the { } group must succeed even if both conditions were false
} | in_scope | anew "$R/urls/archive.txt" > /dev/null
log "    archive URLs (in scope): $(count "$R/urls/archive.txt")"

# =============================================================================
# 6. Merge, dedupe, parameters
# =============================================================================
log "6/7 Merging URLs"

# uro collapses near-duplicates (same path, different param values; static
# files) so the list stays reviewable. all.txt is rebuilt every run.
cat "$R"/urls/katana.txt "$R"/urls/archive.txt "$R"/urls/js_found.txt 2>/dev/null \
    | sort -u | uro | in_scope > "$R/urls/all.txt" || true
log "    unique URLs: $(count "$R/urls/all.txt")"

# URLs with a query string that has at least one name=value pair.
g -E '\?[^#]*=' "$R/urls/all.txt" | sort -u > "$R/params/params.txt"
# Same URLs with every parameter value replaced by FUZZ (input for fuzzers).
qsreplace FUZZ < "$R/params/params.txt" | sort -u > "$R/params/fuzz_params.txt"
log "    URLs with parameters: $(count "$R/params/params.txt")"

# =============================================================================
# 7. JavaScript: download once, analyze from disk
# =============================================================================
g -Ei '\.js([?#]|$)' "$R/urls/all.txt" | sort -u > "$R/js/js_urls.txt"

if [[ "$SKIP_ACTIVE" != "1" ]] && has "$R/js/js_urls.txt"; then
    log "7/7 JavaScript ($(count "$R/js/js_urls.txt") files, ${DELAY}s apart)"
    touch "$R/js/index.tsv"                     # filename <TAB> source URL
    while IFS= read -r url; do
        # Stable file name from a checksum of the URL, so reruns skip files
        # already downloaded.
        name="$(printf '%s' "$url" | cksum | cut -d' ' -f1).js"
        [[ -f "$R/js/files/$name" ]] && continue
        # -f fail on HTTP errors (no 404 pages saved), -s silent, -S show
        # errors, -k accept bad TLS certs (common on test hosts). No -L on
        # purpose: following a redirect could land on an out-of-scope host,
        # because only the original URL was scope-filtered.
        if curl -fsSk --max-time 15 ${HDR[@]+"${HDR[@]}"} ${CURL_PXY[@]+"${CURL_PXY[@]}"} \
                -o "$R/js/files/$name" "$url" 2>/dev/null; then
            printf '%s\t%s\n' "$name" "$url" >> "$R/js/index.tsv"
        fi
        sleep "$DELAY"
    done < "$R/js/js_urls.txt"

    # Stream every downloaded file through the extractors. find -exec cat {} +
    # avoids "argument list too long" and works when there are zero files.
    js_text() { find "$R/js/files" -type f -name '*.js' -exec cat {} +; }

    # Quoted paths like "/api/v2/users" or '/admin/export?id='.
    # [\"'\`] = a double quote, single quote, or backtick.
    js_text | g -oE "[\"'\`]/[A-Za-z0-9_./?=&%:{}-]{2,}[\"'\`]" \
        | tr -d "\"'\`" | g -vE '^//' | sort -u > "$R/js/endpoints.txt"

    # Full URLs inside the JS (often API base URLs). Kept only if in scope,
    # then merged into all.txt.
    js_text | g -oE "https?://[A-Za-z0-9._~:/?#@!\$&+,;=%-]+" | in_scope \
        | sort -u | anew "$R/urls/js_found.txt" > /dev/null
    anew "$R/urls/all.txt" < "$R/urls/js_found.txt" > /dev/null

    # Parameter names used in query strings inside the JS: ?userId= / &role=
    # This is a wordlist for parameter discovery (Arjun, x8, Burp Param Miner).
    js_text | g -oE '[?&][A-Za-z0-9_-]{2,}=' | tr -d '?&=' | sort -u > "$R/params/js_params.txt"

    log "    downloaded: $(count "$R/js/index.tsv") | paths: $(count "$R/js/endpoints.txt") | param names: $(count "$R/params/js_params.txt")"
else
    log "7/7 JavaScript skipped"
fi

log "Done. Next: ../../scripts/triage.sh recon"
