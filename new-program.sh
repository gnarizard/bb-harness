#!/usr/bin/env bash
# =============================================================================
# new-program.sh  --  create a ready-to-use folder for one bug bounty program
# =============================================================================
#
# ROLE IN THE HARNESS
#   Entry point for a new program. Each program gets its own copy of template/,
#   so its rules, scope and settings can be edited without affecting others.
#   Later changes to template/ do not reach folders that already exist.
#
# USAGE
#   ./new-program.sh <program-handle> <path/to/scope.csv>
#   ./new-program.sh acme ~/Downloads/acme_scope.csv
#
# WHAT IT DOES
#   1. Copies template/ to programs/<handle>/ (CLAUDE.md, .claude/ hook,
#      settings and agents, scope/allow_infra.txt, empty work folders).
#   2. Runs scripts/scope.py on your CSV to fill programs/<handle>/scope/.
#   3. Puts the program handle and this harness's path into CLAUDE.md.
#   4. Prints what to do next.
# =============================================================================

# -e: stop on errors.  -u: unset variables are errors.  -o pipefail: a pipeline
# fails if any stage fails.
set -euo pipefail

# Print an error to stderr and exit.
die() { echo "[!] $*" >&2; exit 1; }

[[ $# -eq 2 ]] || die "Usage: $0 <program-handle> <scope.csv>"
HANDLE="$1"
CSV="$2"

# Only safe characters in the folder name (blocks "../" tricks and spaces).
[[ "$HANDLE" =~ ^[A-Za-z0-9_-]+$ ]] || die "Handle may only contain letters, digits, _ and -"
[[ -f "$CSV" ]] || die "CSV not found: $CSV"

# Absolute path of the folder this script lives in, wherever it is run from.
HARNESS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HARNESS/programs/$HANDLE"

# Never overwrite an existing program folder: it may hold notes and evidence.
[[ -e "$DEST" ]] && die "$DEST already exists. Re-run scope.py there instead of recreating it."

# 1. Copy the template. Copying the folder itself (not template/*) also
#    copies hidden entries such as .claude/.
mkdir -p "$HARNESS/programs"
cp -R "$HARNESS/template" "$DEST"

# 2. Build the scope files. If this fails, remove the half-made folder.
if ! python3 "$HARNESS/scripts/scope.py" "$CSV" --out-dir "$DEST/scope"; then
    rm -rf "$DEST"
    die "scope.py failed; nothing was created."
fi
cp "$CSV" "$DEST/scope/source_scope.csv"   # keep the original for reference

# 3. Fill placeholders. "sed -i.bak" works on both GNU (Linux) and BSD (macOS)
#    sed; the .bak copy is deleted right after. "|" is the delimiter because
#    paths contain "/".
sed -i.bak -e "s|{{PROGRAM_HANDLE}}|$HANDLE|g" -e "s|{{HARNESS_DIR}}|$HARNESS|g" "$DEST/CLAUDE.md"
rm -f "$DEST/CLAUDE.md.bak"

# Make sure the hook and scripts are executable.
chmod +x "$DEST/.claude/hooks/scope_guard.py" "$HARNESS"/scripts/*.sh "$HARNESS"/scripts/*.py

# 4. Next steps.
# The unquoted EOF lets the shell fill in $DEST and $HARNESS below.
cat <<EOF

[+] Created $DEST

Next:
  1. Review   $DEST/scope/other_assets.txt  and  asset_notes.txt
  2. Fill in the "Rules of engagement" block in $DEST/CLAUDE.md
  3. Edit the deny list in $DEST/.claude/settings.json to match what the
     program allows (e.g. remove ffuf if fuzzing is permitted)
  4. Sanity-check scope:
       python3 $DEST/.claude/hooks/scope_guard.py --scope-dir $DEST/scope --check <host> ...
  5. cd $DEST
     BB_HEADER="<header>" RATE=5 $HARNESS/scripts/recon.sh
     (use the exact header the program's policy asks for; leave out
     BB_HEADER if it asks for none)
     $HARNESS/scripts/triage.sh recon
  6. Start Burp, then run: claude
EOF
