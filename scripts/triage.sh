#!/usr/bin/env bash
# =============================================================================
# triage.sh  --  rank recon output so a human (or the surface-analyst agent)
#                looks at the most promising endpoints first
# =============================================================================
#
# ROLE IN THE HARNESS
#   Runs after recon.sh and works on its output files; it sends no traffic. The
#   surface-analyst agent starts from these lists instead of the full URL list.
#
# USAGE (from the program folder):
#   ../../scripts/triage.sh [recon_dir] [top_n]
#   ../../scripts/triage.sh recon 200
#
# INPUTS (written by recon.sh; missing files are skipped)
#   recon/urls/all.txt            every in-scope URL
#   recon/params/fuzz_params.txt  URLs with values replaced by FUZZ
#   recon/js/endpoints.txt        paths found in JavaScript (no host part)
#
# OUTPUTS (in recon/triage/)
#   top_targets.txt          top N candidates, best first
#   top_targets_scored.txt   same list with the score, so you can see WHY
#   admin_targets.txt  auth_targets.txt  upload_targets.txt  api_targets.txt
#   redirect_ssrf_targets.txt   params that take a URL/path (redirect, SSRF)
#   idor_targets.txt            params that look like object IDs
# =============================================================================

# Stop on errors, on unset variables, and when any pipeline stage fails.
set -euo pipefail

RECON_DIR="${1:-recon}"
TOP_N="${2:-200}"

[[ -d "$RECON_DIR" ]] || { echo "[!] Not a folder: $RECON_DIR" >&2; exit 1; }
[[ "$TOP_N" =~ ^[0-9]+$ ]] || { echo "[!] top_n must be a number" >&2; exit 1; }

# grep that does not abort the script when nothing matches (see recon.sh).
g() { grep "$@" || [ "$?" -eq 1 ]; }

OUT="$RECON_DIR/triage"
mkdir -p "$OUT"

# A private temp folder; the trap deletes it however the script exits.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[+] Triage for $RECON_DIR"

# -----------------------------------------------------------------------------
# 1. Collect candidates from whichever input files exist.
# -----------------------------------------------------------------------------
inputs=()
for f in "$RECON_DIR/urls/all.txt" "$RECON_DIR/params/fuzz_params.txt" "$RECON_DIR/js/endpoints.txt"; do
    [[ -s "$f" ]] && inputs+=("$f")
done
if [[ ${#inputs[@]} -eq 0 ]]; then
    echo "[!] No recon output found. Run recon.sh first." >&2
    exit 1
fi
cat "${inputs[@]}" | sort -u > "$TMP/all"

# -----------------------------------------------------------------------------
# 2. Normalize: blank every parameter value so ?id=1 and ?id=2 collapse.
#    s/=[^&#]*/=/g  ->  "=" then everything up to the next & or #, all matches.
# -----------------------------------------------------------------------------
sed -E 's/=[^&#]*/=/g' "$TMP/all" | sort -u > "$TMP/norm"
echo "[+] $(wc -l < "$TMP/norm" | tr -d ' ') unique candidates"

# -----------------------------------------------------------------------------
# 3. Score each line. Higher = look sooner. Weights are a starting point;
#    tune them to the program.
# -----------------------------------------------------------------------------
awk '
# w(u, words): true if any of the |-separated words appears as a whole word,
# i.e. surrounded by non-letters (/ . _ - ? & = or the line edge).
function w(u, words) { return u ~ ("(^|[^a-z])(" words ")([^a-z]|$)") }

# p(u, names): true if a query parameter NAME matches, e.g. p(u, "id") hits
# "?id=" or "&id=" but not "?uuid=".
function p(u, names) { return u ~ ("[?&](" names ")=") }

{
    u = tolower($0)
    s = 0

    # Privileged or hidden functionality.
    if (w(u, "admin|administrator|internal|debug|staff|manage|console")) s += 5
    if (w(u, "actuator|swagger|openapi|graphql|graphiql|api-docs"))      s += 5

    # Authentication and session handling.
    if (w(u, "login|signin|signup|register|oauth|sso|saml|auth|token|session|reset|password|mfa|2fa")) s += 4

    # APIs (versioned paths are a strong hint).
    if (w(u, "api|rest|v1|v2|v3|v4"))                s += 3

    # File handling.
    if (w(u, "upload|uploads|attachment|attachments|import|export|download|file|files")) s += 4

    # User / account / tenant objects = authorization boundaries.
    if (w(u, "user|users|account|accounts|profile|org|orgs|team|teams|tenant|invoice|billing")) s += 3

    # Parameters in general, then the high-value kinds.
    if (u ~ /[?&][^=&#]+=/)                                         s += 2
    if (p(u, "id|uid|user_?id|account_?id|org_?id|[a-z_]*_id|guid")) s += 3   # IDOR
    if (p(u, "url|uri|link|src|dest|destination|redirect|redirect_uri|return|return_to|next|callback|continue|target|r|u")) s += 4  # redirect/SSRF
    if (p(u, "file|filename|path|template|page|doc|document|folder|include")) s += 4   # traversal/LFI

    # Static assets are rarely interesting by themselves.
    if (u ~ /\.(css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webp)(\?|$)/) s -= 5

    print s "\t" $0
}
' "$TMP/norm" | sort -t$'\t' -k1,1nr > "$TMP/scored"

# -----------------------------------------------------------------------------
# 4. Top N (with and without scores).
# -----------------------------------------------------------------------------
# The score is the first tab-separated column; cut -f2 drops it for the plain list.
head -n "$TOP_N" "$TMP/scored" > "$OUT/top_targets_scored.txt"
cut -f2 "$OUT/top_targets_scored.txt" > "$OUT/top_targets.txt"

# -----------------------------------------------------------------------------
# 5. Category lists (whole-word matches, case-insensitive).
#    [^a-z] boundaries do the same job as the awk w() function above.
# -----------------------------------------------------------------------------
B='(^|[^a-z])'      # left word boundary
E='([^a-z]|$)'      # right word boundary
g -Ei "${B}(admin|administrator|internal|debug|staff|actuator|swagger|graphql)${E}" "$TMP/norm" > "$OUT/admin_targets.txt"
g -Ei "${B}(login|signin|oauth|sso|saml|auth|session|token|reset|password|mfa)${E}" "$TMP/norm" > "$OUT/auth_targets.txt"
g -Ei "${B}(upload|uploads|attachment|attachments|import|file|files)${E}"            "$TMP/norm" > "$OUT/upload_targets.txt"
g -Ei "${B}(api|rest|graphql|v[0-9])${E}"                                            "$TMP/norm" > "$OUT/api_targets.txt"
g -Ei '[?&](url|uri|link|src|dest|destination|redirect|redirect_uri|return|return_to|next|callback|continue|target)=' \
      "$TMP/norm" > "$OUT/redirect_ssrf_targets.txt"
# The parameter names the awk IDOR rule scores, plus uuid, which is listed here
# but not scored. Spelled out so that "paid=" or "valid=" (which merely END in
# "id") do not match.
g -Ei '[?&](id|uid|user_?id|account_?id|org_?id|[a-z_]*_id|guid|uuid)=' "$TMP/norm" > "$OUT/idor_targets.txt"

# -----------------------------------------------------------------------------
# 6. Summary.
# -----------------------------------------------------------------------------
echo "[+] Done. Outputs in $OUT:"
for f in top_targets admin_targets auth_targets upload_targets api_targets redirect_ssrf_targets idor_targets; do
    printf '    %-26s %s\n' "$f.txt" "$(wc -l < "$OUT/$f.txt" | tr -d ' ')"
done
echo "[i] JS paths (no host) are mixed into the list; resolve them against the live host they came from."
