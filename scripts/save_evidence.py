#!/usr/bin/env python3
# =============================================================================
# save_evidence.py  --  save one request/response pair as clean evidence files
# =============================================================================
#
# ROLE IN THE HARNESS
#   The tester agent saves every request/response pair through this script. The
#   files it writes are what the skeptic agent reviews and what reports cite, so
#   no live credential may end up in them.
#
# USAGE (from the program folder):
#   python3 ../../scripts/save_evidence.py evidence/H-003 \
#       --request evidence/H-003/raw-request.tmp \
#       --response evidence/H-003/raw-response.tmp \
#       --token-a-file evidence/H-003/.token-a \
#       --token-b-file evidence/H-003/.token-b \
#       --remove-inputs
#
#   Writes evidence/H-003/NN-request.txt and NN-response.txt. NN is the next
#   free step number (01, 02, ...) unless --step is given.
#
# WHAT IT DOES
#   1. Real line breaks. Burp MCP output often shows line breaks as the two
#      characters \r\n. Those become real CRLFs, and every header line ends
#      in CRLF as on the wire. In the body, written-out \r\n is converted
#      too and real CRLFs become LF; the rest is kept as it is.
#   2. Tokens. Every copy of account A's token becomes <TOKEN_A>, and B's
#      becomes <TOKEN_B> (headers, cookies, JSON bodies, URLs).
#   3. Leak check. If any "eyJ..." (a JWT or other base64 JSON) remains after
#      replacement, NOTHING is written and it exits with code 3.
#   4. Other secrets. Any other value in an Authorization, Cookie, Set-Cookie,
#      API-key, token or session header becomes <REDACTED>, with or without
#      token files. Opaque (non-eyJ) secrets in a body are NOT detected.
#
# WHY TOKENS COME FROM FILES
#   A token on the command line would be stored in the Claude Code transcript
#   as part of the Bash command, and its dots can make scope_guard.py treat
#   it as a hostname. Write each token to a file (e.g. with the Write tool),
#   pass the file, and let --remove-inputs delete it after a successful save.
#   A token file holds the token alone; a leading "Bearer " is accepted.
#
# EXIT CODES: 0 saved, 1 bad input or I/O error, 2 unknown or malformed option,
# 3 unreplaced eyJ... found.
# =============================================================================

import argparse          # command-line flags
import os                # deleting input files
import re                # finding tokens and blank lines
import sys               # stdin, stderr, exit codes
from pathlib import Path

# Same pattern scope_guard.py masks in its audit log. "eyJ" is base64 for '{"',
# the start of every JWT header (and of other base64-encoded JSON). Up to two more
# dot-separated parts follow: the payload and the signature.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*){0,2}")
# A header line that carries a credential, including folded continuation lines.
# Applied to the whole message, so headers after "100 Continue" are covered too.
# Group 1 is the name with its colon: one of the standard names, or any name that
# the lookahead finds "api key", "token" or "session" in. Group 2 is the value,
# including following lines that start with a space or tab (folded headers).
SECRET_HEADER_RE = re.compile(
    r"(?im)^([ \t]*(?:(?:proxy-)?authorization|(?:set-)?cookie"
    r"|(?=[\w-]*?(?:api[-_]?key|token|session))[\w-]+)[ \t]*:)"
    r"[ \t]*([^\r\n]*(?:\r?\n[ \t]+[^\r\n]+)*)")
# A header value part that is only a placeholder: "Bearer <TOKEN_A>", "sid=<TOKEN_B>".
# Anchored at both ends, so a secret next to a placeholder is still redacted.
PLACEHOLDER_RE = re.compile(r"^(?:[\w-]+ +|[^\s=;]+=)?<TOKEN_[AB]>$")
# Existing evidence files: 01-request.txt, 12-response.txt, ...
STEP_FILE_RE = re.compile(r"^(\d+)-(?:request|response)\.txt$")


# Print an error and exit. Code 3 is reserved for the leak check.
def die(msg, code=1):
    print(f"save_evidence: {msg}", file=sys.stderr)
    sys.exit(code)


def read_input(path):
    """Read a file, or stdin when path is '-'."""
    try:
        if path == "-":
            return sys.stdin.read()
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        die(f"cannot read {path}: {exc}")


def real_line_breaks(text):
    """Return the message with real line breaks and CRLF-terminated headers.

    Written-out \\r\\n pairs become real CRLFs. If the message has no real
    line break at all, written-out \\n become real ones too. A \\n inside a
    JSON body of a message that already has real line breaks is left alone.
    """
    text = text.replace("\\r\\n", "\r\n")
    if "\n" not in text:
        text = text.replace("\\n", "\n")
    # Header block = everything before the first blank line; the rest is body.
    m = re.search(r"\r?\n\r?\n", text)
    head, body = (text[:m.start()], text[m.end():]) if m else (text, "")
    lines = [line.rstrip("\r") for line in head.strip("\r\n").split("\n")]
    return "\r\n".join(lines) + "\r\n\r\n" + body


def read_token(path, label):
    """Read a token file. Accepts 'eyJ...' or 'Bearer eyJ...'."""
    if not path:
        return ""
    tok = read_input(path).strip()
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
    if len(tok) < 16:
        die(f"{label} {path}: token is only {len(tok)} characters; write the full token")
    if any(c.isspace() for c in tok):
        die(f"{label} {path}: must hold one token and nothing else")
    return tok


def leftovers(name, text):
    """Describe every eyJ... still in text, without printing the secret part."""
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in JWT_RE.finditer(line):
            found.append(f"{name}:{n}: {m.group(0)[:10]}... ({len(m.group(0))} chars)")
    return found


def redact_headers(text):
    """Replace credential header values with <REDACTED>, keeping <TOKEN_A>/<TOKEN_B>."""
    # Rebuild one header. Parts are judged separately, so a cookie header keeps
    # "sid=<TOKEN_A>" while its other cookies are redacted.
    def clean(m):
        parts = [p.strip() for p in m.group(2).split(";")]
        kept = [p if PLACEHOLDER_RE.match(p) else "<REDACTED>" for p in parts if p]
        # Collapse repeats: "<REDACTED>; <REDACTED>" says nothing extra.
        return m.group(1) + " " + "; ".join(dict.fromkeys(kept))
    return SECRET_HEADER_RE.sub(clean, text)


def next_step(folder):
    """Highest existing NN in folder, plus one (1 for a new folder)."""
    nums = [int(m.group(1)) for p in folder.glob("*.txt")
            if (m := STEP_FILE_RE.match(p.name))]
    return max(nums, default=0) + 1


# Validate the options, clean the messages in memory, and write only if the leak
# check passes.
def main():
    ap = argparse.ArgumentParser(description="Save one request/response pair as clean evidence.")
    ap.add_argument("folder", help="evidence folder, e.g. evidence/H-003")
    ap.add_argument("--request", help="file with the raw request ('-' = stdin)")
    ap.add_argument("--response", help="file with the raw response ('-' = stdin)")
    ap.add_argument("--token-a-file", help="file holding account A's token -> <TOKEN_A>")
    ap.add_argument("--token-b-file", help="file holding account B's token -> <TOKEN_B>")
    ap.add_argument("--step", type=int, help="step number (default: next free)")
    ap.add_argument("--force", action="store_true", help="overwrite an existing step")
    ap.add_argument("--remove-inputs", action="store_true",
                    help="after saving, delete the request/response and token files")
    args = ap.parse_args()

    # Reject unusable combinations before reading any file.
    if not (args.request or args.response):
        die("give --request and/or --response")
    if args.request == "-" and args.response == "-":
        die("only one of --request/--response can be '-' (stdin)")
    if "-" in (args.token_a_file, args.token_b_file):
        die("token files cannot be '-'")
    if args.step is not None and args.step < 1:
        die("--step must be 1 or more")

    tokens = [("<TOKEN_A>", read_token(args.token_a_file, "--token-a-file")),
              ("<TOKEN_B>", read_token(args.token_b_file, "--token-b-file"))]
    # Identical tokens would label both accounts <TOKEN_A> and hide the mix-up.
    if tokens[0][1] and tokens[0][1] == tokens[1][1]:
        die("the A and B token files hold the same token")

    folder = Path(args.folder)
    step = args.step if args.step is not None else next_step(folder)

    # Clean everything in memory first.
    outputs, problems = {}, []
    for kind, src in (("request", args.request), ("response", args.response)):
        if not src:
            continue
        text = real_line_breaks(read_input(src))
        for label, tok in tokens:
            if tok:
                text = text.replace(tok, label)
        path = folder / f"{step:02d}-{kind}.txt"
        problems += leftovers(path.name, text)
        outputs[path] = redact_headers(text)

    # Leak check BEFORE writing anything, so a token never lands in evidence.
    if problems:
        die("unreplaced eyJ... value(s); nothing was saved:\n  " + "\n  ".join(problems)
            + "\nWrite the owner's token to a token file, pass it, and run again.", code=3)

    existing = [p for p in outputs if p.exists()]
    if existing and not args.force:
        die(f"{existing[0]} already exists (use --step N or --force)")

    folder.mkdir(parents=True, exist_ok=True)
    for path, text in outputs.items():
        with open(path, "w", encoding="utf-8", newline="") as f:   # keep CRLFs
            f.write(text)
        print(f"saved {path}")

    # Reached only after a successful save, so a failed run keeps its inputs.
    if args.remove_inputs:
        for src in (args.request, args.response, args.token_a_file, args.token_b_file):
            if src and src != "-" and os.path.exists(src):
                os.remove(src)
                print(f"removed {src}")


if __name__ == "__main__":
    main()
