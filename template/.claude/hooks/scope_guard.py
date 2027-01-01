#!/usr/bin/env python3
# =============================================================================
# scope_guard.py  --  one definition of "in scope", enforced in two places
# =============================================================================
#
# ROLE IN THE HARNESS
#   new-program.sh copies this file into each program folder, next to the scope
#   files that scope.py generates. .claude/settings.json registers it as a hook,
#   and recon.sh uses it as a filter. Every scope decision is made here.
#
# WHY THIS EXISTS
#   Rules written in CLAUDE.md are suggestions to the model. A model can
#   misread them, forget them after a long session, or be talked out of them
#   by text on a target page (prompt injection). This script is code, so it
#   runs the same way every time. Claude Code calls it BEFORE every Bash,
#   WebFetch and MCP tool call (that is a "PreToolUse hook"), and it can block
#   the call before anything leaves your machine.
#
# THREE MODES
#   1) Hook mode (no arguments). Claude Code pipes a JSON description of the
#      tool call into stdin. It extracts every host the call would touch and:
#        - BLOCK the call (exit code 2) if any host is out of scope;
#        - ASK for approval if it looks state-changing (POST/PUT/PATCH/
#          DELETE), because that can affect real data;
#        - otherwise stay silent (exit 0), so Claude Code's normal permission
#          prompts carry on as usual.
#   2) Filter mode (--filter). Reads hostnames or URLs, one per line, on stdin
#      and prints only the in-scope lines. recon.sh pipes every tool's output
#      through this, so the scripts and the hook can never disagree.
#   3) Check mode (--check HOST ...). Prints how each host is classified.
#      Use it by hand to sanity-check a scope:  scope_guard.py --check a.b.com
#
# SCOPE FILES  (in <program>/scope/, written by scope.py)
#   domains.txt       exact hostnames                  e.g. app.example.com
#   wildcards.txt     roots whose SUBDOMAINS are in    e.g. example.com
#                     scope (from "*.example.com").    (apex not included)
#   ips.txt           IP addresses and CIDR ranges     e.g. 203.0.113.0/24
#   out_of_scope.txt  explicit exclusions; ALWAYS win  host, *.root, IP/CIDR
#   allow_infra.txt   non-target hosts you allow       localhost, Collaborator,
#                     (you edit this one by hand)      archive services
#
# LIMITS
#   - This is a tripwire, not a sandbox. It reads the text of a command. It
#     cannot see a hostname hidden in a shell variable ($TARGET), built at
#     runtime, base64-encoded, or read from a file it does not scan. A real
#     network boundary (a firewall, or Burp set to drop out-of-scope requests)
#     is the stronger control; use both.
#   - Scripts are searched for URLs only. Bare hosts inside a script, and
#     scripts over 1 MB, are not checked.
#   - Bare words that look like hostnames are treated as hosts, also inside
#     quotes, so a command mentioning e.g. "socket.io" or "sys.argv" may be
#     blocked. The block message tells Claude to stop and ask the user, which
#     is the safe failure mode.
# =============================================================================

import argparse          # command-line flags for --filter / --check
import ipaddress         # parses IPs and CIDRs, and answers "is IP in network?"
import json              # hook input arrives as JSON; "ask" decisions leave as JSON
import os                # environment variables and file-existence checks
import re                # regular expressions to find URLs/hosts inside text
import shlex             # splits a shell command into words the way bash would
import sys               # stdin, stderr, exit codes
import time              # timestamps for the audit log
from pathlib import Path             # convenient, cross-platform file paths
from urllib.parse import urlsplit    # splits a URL into scheme/host/port/path


# -----------------------------------------------------------------------------
# Patterns
# -----------------------------------------------------------------------------

# A URL with a network scheme, e.g. https://a.b.com/x?y=1 . The part after
# "://" runs until a character that cannot be part of a URL in a shell command
# (whitespace, quotes, angle brackets, backtick, pipe, semicolon, parenthesis).
URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s'\"<>`|;()]+")

# A "Host:" header line inside a raw HTTP request (Burp MCP sends raw requests).
# (?im): case-insensitive, and ^ matches at the start of every line.
HOST_HEADER_RE = re.compile(r"(?im)^host:[ \t]*([^\s]+)")

# A bare hostname such as api.example.com or api.example.com:8443 .
# Each label: starts/ends with a letter or digit, may contain hyphens, max 63.
# Then a dot. The last label (the TLD) must be letters, or an IDN "xn--" label.
HOSTNAME_RE = re.compile(
    r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"   # one or more "label."
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})"               # the TLD
    r"(?::\d{1,5})?$"                                    # optional :port
)

# A bare IPv4 address, optionally with :port or /cidr. Validated later by the
# ipaddress module, so this regex only has to find candidates.
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5}|/\d{1,2})?$")

# Words that end like a hostname but are almost always FILE names. Several of
# these are also real TLDs (.sh, .py, .md), so a host like "foo.sh" written
# WITHOUT a scheme slips past bare-word detection. With a scheme
# (https://foo.sh) it is always caught by URL_RE.
FILE_EXTS = {
    "txt", "json", "jsonl", "log", "csv", "tsv", "yaml", "yml", "xml", "html",
    "htm", "js", "mjs", "jsx", "ts", "tsx", "css", "py", "sh", "md", "conf",
    "cfg", "ini", "out", "gz", "zip", "tar", "pdf", "png", "jpg", "jpeg",
    "gif", "svg", "har", "pcap", "req", "bak", "tmp", "lock", "toml", "rb",
    "pl", "go", "rs", "java", "c", "h", "php", "sql", "db", "sqlite", "env",
}

# Files with these extensions are scripts. If a Bash command runs one, the script
# is read too and the URLs inside it are checked, so "write test.py with an
# out-of-scope URL, then run it" does not get around the guard.
# Scripts that are only read (cat, grep, ...) are not searched.
SCRIPT_EXTS = {".py", ".sh", ".bash", ".js", ".mjs", ".rb", ".pl", ".php", ".ps1"}

# Characters that separate words or commands in a shell: whitespace, quotes and
# ; | & ( ) $ ` < > . Splitting on them exposes "evil.com" in "dig evil.com;ls".
SHELL_SPLIT_RE = re.compile(r"[\s;|&()$`<>'\"]+")

# Programs that run a script file given as an argument or on stdin.
INTERPRETER_RE = re.compile(
    r"^(?:python[\d.]*|pypy3?|bash|sh|zsh|dash|ksh|node|nodejs|deno|bun|ruby|perl|php|pwsh|uv|eval"
    r"|pytest|tsx|ts-node)$")
# Programs that run the command that follows them, and shell keywords before one.
WRAPPERS = {"sudo", "env", "timeout", "nice", "nohup", "time", "exec", "xargs", "command",
            "stdbuf", "setsid", "watch", "parallel", "if", "then", "else", "elif", "do",
            "while", "until", "!", "{", "coproc"}
# Programs that only read their arguments, so "grep python3 a.py" runs nothing.
READERS = {"cat", "grep", "egrep", "fgrep", "rg", "head", "tail", "less", "more", "wc", "ls",
           "file", "stat", "diff", "cmp", "nl", "tac", "sort", "uniq", "cut", "strings", "xxd",
           "md5sum", "sha256sum", "echo", "printf", "which", "cp", "mv", "rm", "chmod"}

# bash's built-in network paths: /dev/tcp/<host>/<port> and /dev/udp/... The group
# captures the host: everything up to the next slash or shell metacharacter.
DEV_TCP_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s;|&()<>`]+)")
# An innermost brace expansion: {a,b} or {1..9}. Excluding braces from the content
# ([^{}]) finds the innermost pair first, so nested braces unfold step by step.
BRACE_RE = re.compile(r"\{([^{}]*,[^{}]*|\w+\.\.\w+)\}")

# curl options that send a request body (which usually means a state change).
# Long options: --data, --data-raw/-binary/-urlencode/-ascii, --form,
# --form-string, --json, --upload-file. Short options -d/-F/-T also match with
# the value attached (-d'a=1', -T./f) or after argument-less flags (-sd, -sF).
# [sSvkLiIfgGjlnNqZ], here and below, lists the curl short flags that take no
# argument. Allowing only those keeps "-odF" (output file "dF") from matching.
CURL_BODY_RE = re.compile(
    r"(?:^|\s)(?:"
    r"--(?:data(?:-raw|-binary|-urlencode|-ascii)?|form|form-string|json|upload-file)(?:\s|=|$)"
    r"|-[sSvkLiIfgGjlnNqZ]*[dFT]"
    r")"
)
# The HTTP methods that change state.
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# curl's explicit method option: -X POST, -XPOST, -sXPOST or --request=DELETE.
# [\s='\"]* also allows quotes between the option and the method. Only the method
# is case-insensitive, because -x (proxy) is a different option from -X.
CURL_METHOD_RE = re.compile(r"(?:-[A-Za-z]*X|--request)[\s='\"]*((?i:POST|PUT|PATCH|DELETE))\b")
# wget options that make it send a body or a non-GET method.
WGET_WRITE_RE = re.compile(r"(?i)--(?:post-data|post-file|body-data|body-file|method[\s=]*['\"]?(?:POST|PUT|PATCH|DELETE))")
# The first line of a raw HTTP request that changes state, e.g. "POST /x HTTP/1.1".
# (?m) lets ^ match at any line, in case the message has leading text.
RAW_WRITE_RE = re.compile(r"(?m)^\s*(POST|PUT|PATCH|DELETE)\s+\S+\s+HTTP/\d")

# Secrets that must never reach the audit log (logs/scope_guard.jsonl).
# A header or field is secret if its name contains one of these words. The
# lookahead excludes "author" and "authority" (HTTP/2's ":authority" is the host)
# but keeps "authorization" and "authorisation".
SECRET_WORDS = r"(?:auth(?!or(?!i[sz]))|token|key|session|cookie|pass|secret)"
SECRET_NAME_RE = re.compile(SECRET_WORDS, re.I)
# Such a name as a whole word: (?<![\w-]) requires the start of a word, and the
# lookahead requires a secret word somewhere in it. It runs once per word, so a huge
# input cannot make the hook slow (a hook that times out does not block).
SECRET_NAME = r"(?<![\w-])(?=[\w-]*?" + SECRET_WORDS + r")([\w-]+)"
# "Authorization: ..." / "X-Api-Key: ..." header text inside a shell command. The
# value ends at a line break, an escaped one (\r or \n written out), or a quote.
# The optional quotes around the colon also cover JSON: "token": "...".
SECRET_HEADER_RE = re.compile(
    r"(?i)" + SECRET_NAME + r"(['\"]?\s*:\s*['\"]?)(?:(?!\\[rn])[^\r\n\"'])*")
# The same in a raw HTTP message, where quotes are part of the value.
SECRET_RAW_HEADER_RE = re.compile(
    r"(?i)" + SECRET_NAME + r"(['\"]?\s*:\s*['\"]?)(?:(?!\\[rn])[^\r\n])*")
# One shell argument: quoted and unquoted parts joined. The alternatives are a
# 'single' part, a "double" part (with \" escapes), an escaped character, and a
# plain character. A missing closing quote runs to the end of the text.
SHELL_ARG = r"((?:'[^']*(?:'|$)|\"(?:\\.|[^\"\\])*(?:\"|$)|\\.|[^\s'\"\\])+)"
# curl -b/--cookie and -H/--header, alone or after argument-less flags (-sb, -sH).
# (?s) lets a quoted value span lines, and (?<!\S) requires the start of a word.
# (?=[\s=]) requires the long option's name to end there.
CURL_COOKIE_RE = re.compile(
    r"(?s)(?<!\S)(-[sSvkLiIfgGjlnNqZ]*b|--cookie(?=[\s=]))[\s=]*" + SHELL_ARG)
CURL_HEADER_RE = re.compile(
    r"(?s)(?<!\S)(-[sSvkLiIfgGjlnNqZ]*H|--header(?=[\s=]))[\s=]*" + SHELL_ARG)
# curl -u/--user and -U/--proxy-user.
CURL_USER_RE = re.compile(
    r"(?s)(?<!\S)(-[sSvkLiIfgGjlnNqZ]*[uU]|--(?:proxy-)?user(?=[\s=]))[\s=]*" + SHELL_ARG)
# --token X, --password=X, --api-key X. After a space, a following option
# ("--no-auth -v") is not a value, hence (?!-). With "=", a leading dash is allowed.
SECRET_ARG_RE = re.compile(
    r"(?is)(?<![\w-])(--(?=[\w-]*?" + SECRET_WORDS + r")[\w-]+['\"]?)(=|\s+(?!-))" + SHELL_ARG)
# name=value with a secret name: ?token=X in a URL, password=X in a form, API_KEY=X.
# Names may contain . [ ] % as in user[password]. The value is a quoted string, or
# runs to the next &, whitespace, quote or #, so later parameters stay readable.
SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?<![\w.\[\]%-])((?=[\w.\[\]%-]*?" + SECRET_WORDS + r")[\w.\[\]%-]+=)"
    r"(?:\$?'[^']*(?:'|$)|\"[^\"]*(?:\"|$)|[^&\s'\"#]+)")
# The password in https://user:password@host/. Only the password is replaced.
URL_PASSWORD_RE = re.compile(r"(://[^/\s:@]*:)[^/\s@]+@")
# A JWT (or any base64url JSON blob starting {" -> "eyJ"), with up to 3 segments.
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*){0,2}")


# -----------------------------------------------------------------------------
# Small helpers
# -----------------------------------------------------------------------------

def normalize_host(raw):
    """Turn 'HTTPS://User@API.Example.com.:443' style fragments into 'api.example.com'.

    Returns '' if nothing usable is left.
    """
    h = (raw or "").strip().strip("'\"").lower()   # trim spaces/quotes, lowercase
    if "@" in h:                                   # drop "user:pass@" prefixes
        h = h.rsplit("@", 1)[1]
    if h.startswith("["):                          # IPv6 in brackets: [::1]:8080
        h = h[1:].split("]", 1)[0]                 # keep what is inside [...]
    elif h.count(":") == 1:                        # one colon = "host:port"
        h = h.split(":", 1)[0]                     # drop the port
    # (two or more colons without brackets = bare IPv6; leave it alone)
    return h.rstrip(".")                           # "example.com." == "example.com"


def mask_curl_header(m):
    """Mask the value of a curl -H argument if the header's name is secret."""
    # Remove quoting characters first, so -H "X-Key":v and -H $'X-Key: v' work too.
    name = re.sub(r"['\"\\$]", "", m.group(2)).split(":", 1)[0].strip()
    if SECRET_NAME_RE.search(name):
        return f"{m.group(1)} '{name}: <masked>'"
    return m.group(0)


def redact(value, key=""):
    """Return a copy of value with credentials masked.

    Covers secret headers, cookies, curl -u, --token style arguments, name=value
    pairs with a secret name (URL queries, forms), URL passwords and JWTs.

    Strings under the key "command" (or with no key) are shell text; any other
    string is a tool argument that may hold a raw HTTP message.
    """
    if isinstance(value, str):
        if SECRET_NAME_RE.search(key):             # {"Cookie": "..."} style args
            return "<masked>"
        # Shell text and raw HTTP need different rules for where a value ends.
        header_re = SECRET_RAW_HEADER_RE
        if key in ("", "command"):
            header_re = SECRET_HEADER_RE
            # Option-specific rules run first, while the quoting is still intact.
            value = CURL_COOKIE_RE.sub(r"\1 <masked>", value)
            value = CURL_HEADER_RE.sub(mask_curl_header, value)
            if re.search(r"\bcurl\b", value):      # -u means other things elsewhere
                value = CURL_USER_RE.sub(r"\1 <masked>", value)
            value = SECRET_ARG_RE.sub(r"\1\2<masked>", value)
        value = SECRET_ASSIGN_RE.sub(r"\1<masked>", value)
        value = URL_PASSWORD_RE.sub(r"\1<masked>@", value)
        value = header_re.sub(lambda m: m.group(1) + m.group(2) + "<masked>", value)
        return JWT_RE.sub("<JWT masked>", value)
    if isinstance(value, dict):
        name = value.get("name")                   # {"name": "Cookie", "value": "..."}
        if isinstance(name, str) and "value" in value and SECRET_NAME_RE.search(name):
            value = {**value, "value": "<masked>"}
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value]
    return value


def as_ip(host):
    """Return an ipaddress object if host is an IP literal, else None."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def read_list(path):
    """Read a scope file: one entry per line, '#' starts a comment, blanks skipped."""
    if not path.is_file():                         # a missing file is an empty list
        return []
    entries = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip().lower()   # strip comments + spaces
        if line:
            entries.append(line)
    return entries


class Rules:
    """One set of matching rules: exact hosts, wildcard roots, and IP networks."""

    # Starts empty; add() fills the three kinds of rule.
    def __init__(self):
        self.exact = set()   # hostnames that must match exactly
        self.roots = set()   # "example.com" here means "*.example.com"
        self.nets = []       # ipaddress network objects

    def add(self, entry, bare_is_wildcard=False):
        """Add one entry.

        Accepts 'host', '*.root', an IP, or a CIDR. When bare_is_wildcard is
        True (only for wildcards.txt), a plain 'example.com' means its
        subdomains.
        """
        e = entry.strip().lower()
        if not e:
            return
        try:                                       # IP or CIDR?
            self.nets.append(ipaddress.ip_network(e, strict=False))
            return                                 # strict=False accepts 10.0.0.5/24
        except ValueError:
            pass                                   # not an IP; treat as a name
        if e.startswith("*."):                     # explicit wildcard form
            self.roots.add(e[2:].rstrip("."))
        elif bare_is_wildcard:
            self.roots.add(e.rstrip("."))
        else:
            self.exact.add(e.rstrip("."))

    def matches(self, host):
        """True if host matches any rule in this set."""
        ip = as_ip(host)
        if ip is not None:                         # IP literal: check the networks
            return any(ip.version == n.version and ip in n for n in self.nets)
        if host in self.exact:                     # exact hostname match
            return True
        # Wildcard match: "a.b.example.com" ends with ".example.com".
        # The leading dot matters: it stops "badexample.com" from matching.
        # The apex itself ("example.com") does NOT match a wildcard root.
        return any(host.endswith("." + root) for root in self.roots)

    # True if no rule was loaded. hook_main then denies every call that has a host.
    def empty(self):
        return not (self.exact or self.roots or self.nets)


class Scope:
    """All scope rules for one program, loaded from the scope/ folder."""

    # Loads every scope file. Missing files count as empty lists (see read_list).
    def __init__(self, scope_dir):
        self.dir = Path(scope_dir)

        self.in_scope = Rules()
        for e in read_list(self.dir / "domains.txt"):
            self.in_scope.add(e)                           # exact hosts
        for e in read_list(self.dir / "wildcards.txt"):
            self.in_scope.add(e, bare_is_wildcard=True)    # roots = subdomains
        for e in read_list(self.dir / "ips.txt"):
            self.in_scope.add(e)                           # IPs / CIDRs

        self.out_of_scope = Rules()
        for e in read_list(self.dir / "out_of_scope.txt"):
            self.out_of_scope.add(e)

        self.infra = Rules()
        for e in read_list(self.dir / "allow_infra.txt"):
            self.infra.add(e)

    def loaded(self):
        """True if at least one in-scope asset exists."""
        return not self.in_scope.empty()

    def classify(self, host):
        """Return one of: 'out_of_scope', 'in_scope', 'infra', 'unknown'.

        Order matters. Exclusions are checked first so they always win, even
        when a wildcard would otherwise cover the host.
        """
        if self.out_of_scope.matches(host):
            return "out_of_scope"
        if self.in_scope.matches(host):
            return "in_scope"
        if self.infra.matches(host):
            return "infra"
        return "unknown"


def find_scope_dir(cli_value=None):
    """Work out where scope/ lives.

    Priority: --scope-dir flag, then $SCOPE_DIR, then
    $CLAUDE_PROJECT_DIR/scope (set by Claude Code for hooks), then the
    folder two levels above this file (<program>/.claude/hooks/ -> <program>/).
    """
    if cli_value:
        return Path(cli_value)
    if os.environ.get("SCOPE_DIR"):
        return Path(os.environ["SCOPE_DIR"])
    if os.environ.get("CLAUDE_PROJECT_DIR"):
        return Path(os.environ["CLAUDE_PROJECT_DIR"]) / "scope"
    return Path(__file__).resolve().parents[2] / "scope"


# -----------------------------------------------------------------------------
# Host extraction: "which hosts would this tool call touch?"
# -----------------------------------------------------------------------------

def hosts_from_urls(text):
    """Find every scheme://host URL in text and return the normalized hosts."""
    found = set()
    for m in URL_RE.finditer(text or ""):
        try:
            host = urlsplit(m.group(0)).hostname   # handles user@, :port, [v6]
        except ValueError:                         # malformed, e.g. bad IPv6
            host = None
        if host:
            found.add(normalize_host(host))
    return found


def looks_like_file(word, cwd):
    """True if a hostname-looking word is really a file name."""
    if os.path.exists(os.path.join(cwd, word)) or os.path.exists(word):
        return True                                # it exists on disk: a file
    ext = word.rsplit(".", 1)[-1].split(":", 1)[0]  # last label without :port
    return ext in FILE_EXTS


def expand_braces(words, budget=100_000):
    """Add the results of bash brace expansion: evil.{com,net} -> evil.com, evil.net.

    Ranges such as {1..9} use their two ends only. The budget (total characters
    added) keeps huge inputs fast; hosts written out in full are found anyway.
    """
    # Each pass expands one innermost brace pair and queues the results, so
    # nested and repeated braces are handled without recursion.
    done, todo = set(words), list(words)
    while todo:
        word = todo.pop()
        m = BRACE_RE.search(word)
        if not m:
            continue
        inner = m.group(1)
        for part in inner.split("," if "," in inner else ".."):
            new = word[:m.start()] + part + word[m.end():]
            budget -= len(new)
            if budget < 0:
                return done
            if new not in done:
                done.add(new)
                todo.append(new)
    return done


def shell_words(command):
    """Return every word in a shell command, split two ways, braces expanded.

    shlex joins quoted parts the way bash does (ev"il".com -> evil.com). The
    metacharacter split finds words touching ; | & ( ) $ ` < > or quotes.
    """
    words = set(SHELL_SPLIT_RE.split(command))
    try:
        words.update(shlex.split(command, posix=True))
    except ValueError:                             # unbalanced quotes etc.
        pass
    words.discard("")
    return expand_braces(words)


def hosts_from_bare_words(command, cwd):
    """Find hostnames/IPs written WITHOUT a scheme, e.g. `dig api.example.com`."""
    # /dev/tcp paths first. Quotes are removed so /dev/tcp/"host"/80 matches too.
    found = {normalize_host(h) for h in DEV_TCP_RE.findall(re.sub(r"['\"\\]", "", command))}
    for word in shell_words(command):
        # One shell word can hold several candidates: --url=a.com,b.com
        # and ${H:-a.com}.
        for piece in re.split(r":[-=+?]|[=,{}]", word):
            piece = piece.strip().strip("'\"").lstrip("@").lower()
            if not piece or "://" in piece:        # URLs are handled elsewhere
                continue
            piece = piece.split("/", 1)[0]         # "a.com/path" -> "a.com"
            # Drop "user@", ":port" and scp's ":path", in both orders, so that
            # "user:pw@a.com" and "user@a.com:b@c" both give "a.com".
            for host in {piece.rsplit("@", 1)[-1].split(":", 1)[0],
                         piece.split(":", 1)[0].rsplit("@", 1)[-1]}:
                if IPV4_RE.match(host):
                    if as_ip(host):                # rejects 999.1.1.1
                        found.add(host)
                elif HOSTNAME_RE.match(host) and not looks_like_file(host, cwd):
                    found.add(normalize_host(host))
    return found


def script_files_in(command, cwd):
    """Return paths of existing script files mentioned in a command."""
    paths = set()
    for word in shell_words(command):
        for piece in {word, word.rsplit("=", 1)[-1]}:      # also f=run.sh
            p = Path(cwd) / piece                  # an absolute piece replaces cwd
            if p.suffix.lower() in SCRIPT_EXTS and p.is_file():
                paths.add(p)
    return paths


def simple_command(text):
    """Return (kind, words) for one simple command, e.g. one part of a pipeline.

    kind: 'run'    runs every script it names (interpreter or wrapper)
          'read'   only reads its arguments
          'other'  runs a script only if that is its first word
    """
    try:
        words = shlex.split(text, posix=True)
    except ValueError:
        words = [w for w in SHELL_SPLIT_RE.split(text) if w]
    # Skip what comes before the real command: VAR=x assignments, wrappers such as
    # sudo, and a wrapper's options (words starting with "-" or a digit, as in
    # "timeout 5").
    wrapped = False
    while words:
        first = words[0].rsplit("/", 1)[-1]
        if first in WRAPPERS:
            wrapped = True
        elif not (re.match(r"^\w+=", words[0]) or (wrapped and re.match(r"^[-\d]", first))):
            break                                  # not VAR=x, and not a wrapper's option
        words = words[1:]
    first = words[0].rsplit("/", 1)[-1] if words else ""
    if first in READERS:
        return "read", words
    # Base names of all words, so /usr/bin/python3 counts as python3.
    names = {w.rsplit("/", 1)[-1] for w in SHELL_SPLIT_RE.split(text)}
    if (wrapped or text.lstrip()[:1] in ("<", ">")     # ">out ./x.sh"
            or words[:1] in (["."], ["source"]) or any(map(INTERPRETER_RE.match, names))
            or (first == "find" and names & {"-exec", "-execdir", "-ok", "-okdir"})):
        return "run", words
    return "other", words


def scripts_executed(command, cwd):
    """Return the named script files that the command runs, not just reads.

    A script counts as run when it is the command itself (./x.sh), or when an
    interpreter is in the same pipeline (python3 x.py, cat x.sh | bash).
    """
    named = script_files_in(command, cwd)
    if not named:
        return set()
    command = command.replace("\\\n", " ")         # join continued lines
    executed = set()
    # Split at ; && || & and newlines, but not inside redirections such as 2>&1.
    for pipeline in re.split(r"\|\||&&|[;\n]|(?<![<>|&])&(?![>&])", command):
        # Set when the pipeline has an interpreter; it may run any script named there.
        runs_all = False
        # Pipes, subshells, $( ) and backticks each start a new simple command.
        for part in re.split(r"[|()`]", pipeline):
            kind, words = simple_command(part)
            first = words[0] if words else ""
            if kind == "run":
                runs_all = True
            if (kind == "run" and "$" in pipeline) or (kind == "other" and "$" in first):
                return named                       # python3 $f: could be any of them
            if kind == "other" and first:
                executed |= script_files_in(shlex.quote(first), cwd)
        if runs_all:
            executed |= script_files_in(pipeline, cwd)
    return executed


def hosts_in_script(path):
    """Read a script (up to 1 MB) and return hosts from URLs on non-comment lines."""
    try:
        if path.stat().st_size > 1_000_000:        # skip huge files (likely data)
            return set()
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    # Commented-out URLs are not contacted, so they do not count.
    code_lines = [
        line for line in text.splitlines()
        if not line.lstrip().startswith(("#", "//"))   # ignore comment lines
    ]
    return hosts_from_urls("\n".join(code_lines))


def walk_strings(value, key=""):
    """Yield (key, string) for every string anywhere inside nested dicts/lists."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from walk_strings(v, str(k))
    elif isinstance(value, list):
        for v in value:
            yield from walk_strings(v, key)


def write_method_field(value):
    """Return the method if any field named method/:method holds a write method.

    Argument formats differ between MCP tools, so this looks at every level, at
    {"name": ":method", "value": "POST"} pairs, and inside JSON passed as text.
    """
    if isinstance(value, str) and value.lstrip()[:1] in ("{", "["):
        try:
            value = json.loads(value)
        except ValueError:
            return ""
    if isinstance(value, dict):
        # Ordinary keys, plus the {"name": ..., "value": ...} style of field.
        fields = [(str(k), v) for k, v in value.items()]
        if "name" in value and "value" in value:
            fields.append((str(value["name"]), value["value"]))
        for key, v in fields:
            if key.strip().lower() in ("method", ":method"):
                for item in v if isinstance(v, list) else [v]:
                    if str(item).strip().upper() in WRITE_METHODS:
                        return str(item).strip().upper()
        # No method at this level: continue with the nested values below.
        value = list(value.values())
    if isinstance(value, list):
        for v in value:
            method = write_method_field(v)
            if method:
                return method
    return ""


def write_reason_curl(command):
    """If a shell command sends a state-changing HTTP request, say why; else ''."""
    if re.search(r"\bcurl\b", command):
        m = CURL_METHOD_RE.search(command)
        if m:
            return f"curl with -X {m.group(1).upper()}"
        if CURL_BODY_RE.search(command):
            return "curl sending a request body (-d/--data/-F/--json/-T)"
    if re.search(r"\bwget\b", command) and WGET_WRITE_RE.search(command):
        return "wget sending a body or non-GET method"
    return ""


def extract(tool_name, tool_input, cwd):
    """Return (hosts, write_reason, script_hosts) for one tool call.

    hosts        set of hostnames/IPs the call would contact
    write_reason non-empty string if the call looks state-changing
    script_hosts the subset of hosts found inside scripts it runs
    """
    hosts, write_reason, script_hosts = set(), "", set()

    if tool_name == "Bash":
        cmd = str(tool_input.get("command", ""))
        hosts |= hosts_from_urls(cmd)                  # https://... in the command
        hosts |= hosts_from_bare_words(cmd, cwd)       # api.example.com, 10.0.0.5
        for script in scripts_executed(cmd, cwd):      # not ones it only reads
            script_hosts |= hosts_in_script(script)
        hosts |= script_hosts
        write_reason = write_reason_curl(cmd)

    elif tool_name == "WebFetch":
        hosts |= hosts_from_urls(str(tool_input.get("url", "")))

    elif tool_name.startswith("mcp__"):
        # MCP tools (Burp etc.) have tool-specific argument names, so EVERY
        # string argument is searched instead of guessing field names.
        for key, text in walk_strings(tool_input):
            hosts |= hosts_from_urls(text)                      # URLs anywhere
            hosts |= {normalize_host(h) for h in HOST_HEADER_RE.findall(text)}
            if "host" in key.lower() and text.strip():          # e.g. targetHostname
                hosts.add(normalize_host(text))
            m = RAW_WRITE_RE.search(text)                       # "POST /x HTTP/1.1"
            if m and not write_reason:
                write_reason = f"raw HTTP {m.group(1)} request"
        method = write_method_field(tool_input)                 # {"method": "POST"}
        if method and not write_reason:
            write_reason = f"HTTP {method} request"

    hosts.discard("")                                  # drop empty leftovers
    return hosts, write_reason, script_hosts


# -----------------------------------------------------------------------------
# Audit log: every decision that involved a host, as one JSON object per line.
# -----------------------------------------------------------------------------

# Append one decision to logs/scope_guard.jsonl. Only "input" is redacted: the
# other fields hold host names and verdicts, and a host such as auth.example.com
# would otherwise have its verdict masked.
def audit(scope_dir, record):
    try:
        log_dir = Path(scope_dir).resolve().parent / "logs"  # <program>/logs/
        log_dir.mkdir(parents=True, exist_ok=True)
        record["input"] = redact(record["input"])      # never log secrets
        record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with open(log_dir / "scope_guard.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except OSError:
        pass  # logging must never break the guard itself


# -----------------------------------------------------------------------------
# Mode 1: hook
# -----------------------------------------------------------------------------

def block(message):
    """Exit code 2 = Claude Code blocks the call and shows stderr to Claude."""
    print(message, file=sys.stderr)
    sys.exit(2)


# Hook mode: read one tool call from stdin, then block it, ask for approval or stay
# silent. The order matters: hosts are judged before the write check, so an
# out-of-scope write is denied instead of offered for approval.
def hook_main(scope_dir):
    # 1. Read the tool-call description Claude Code sends on stdin.
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError) as exc:
        block(f"scope_guard: unreadable hook input ({exc}); blocking to be safe.")

    tool_name = str(event.get("tool_name", ""))
    tool_input = event.get("tool_input") or {}
    cwd = event.get("cwd") or os.getcwd()

    # 2. Work out which hosts this call touches and whether it writes.
    hosts, write_reason, script_hosts = extract(tool_name, tool_input, cwd)

    # 3. Nothing network-related (e.g. `ls`, `grep`): say nothing, exit 0.
    if not hosts and not write_reason:
        sys.exit(0)

    scope = Scope(scope_dir)
    # Redact BEFORE truncating, so a token cut at 300 chars cannot slip through.
    summary = str(redact(tool_input.get("command") or tool_input.get("url") or tool_input))[:300]

    # 4. Fail closed: hosts are involved but no scope is loaded.
    if hosts and not scope.loaded():
        audit(scope_dir, {"tool": tool_name, "decision": "deny", "hosts": sorted(hosts),
                          "reason": "no scope loaded", "input": summary})
        block(f"scope_guard: no in-scope assets found in {scope_dir}. "
              "Run scope.py for this program before any network activity.")

    # 5. Classify every host. Anything not in_scope/infra is a violation.
    verdicts = {h: scope.classify(h) for h in sorted(hosts)}
    bad = {h: v for h, v in verdicts.items() if v not in ("in_scope", "infra")}

    if bad:
        audit(scope_dir, {"tool": tool_name, "decision": "deny", "hosts": verdicts,
                          "input": summary})
        lines = "\n".join(f"  - {h}: {v.replace('_', ' ')}" for h, v in bad.items())
        block(
            "scope_guard BLOCKED this call. These hosts are not in scope:\n"
            f"{lines}\n"
            "Do not retry with another spelling, IP, encoding, redirect, proxy or "
            "variable. If you believe a host is in scope, stop and ask the user. "
            "If a bare word was mistaken for a host (e.g. a file name), rephrase "
            "the command with ./path so it is not hostname-shaped."
        )

    # 6. All hosts are fine. If the call changes state, ask the human. What a
    #    script does to an in-scope host cannot be read reliably from its text,
    #    so a script with an in-scope URL always counts as state-changing.
    targets = sorted(h for h in script_hosts if verdicts.get(h) == "in_scope")
    if targets and not write_reason:
        write_reason = "script that contacts " + ", ".join(targets)
    ask_writes = os.environ.get("SCOPE_GUARD_ASK_WRITES", "1") != "0"
    if write_reason and ask_writes:
        audit(scope_dir, {"tool": tool_name, "decision": "ask", "hosts": verdicts,
                          "reason": write_reason, "input": summary})
        # Exit 0 + JSON on stdout = a structured decision. "ask" shows you a
        # permission prompt even if this tool is otherwise pre-approved.
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": f"Possible state-changing request ({write_reason}). "
                                            "Approve only if it targets your own test accounts.",
            }
        }))
        sys.exit(0)

    # 7. In scope and read-only: log it and stay silent (no auto-approval;
    #    Claude Code's normal permission rules still apply).
    audit(scope_dir, {"tool": tool_name, "decision": "pass", "hosts": verdicts,
                      "input": summary})
    sys.exit(0)


# -----------------------------------------------------------------------------
# Mode 2: filter   (stdin: hosts or URLs, stdout: only the in-scope ones)
# -----------------------------------------------------------------------------

def host_of_line(line):
    """Get the host from one line: a URL, 'host', or 'host:port'."""
    if "://" in line:
        try:
            return normalize_host(urlsplit(line).hostname or "")
        except ValueError:
            return ""
    return normalize_host(line.split()[0].split("/", 1)[0])


# Filter mode: copy the in-scope lines from stdin to stdout. Exits with an error if
# no scope is loaded, so recon.sh stops instead of continuing unfiltered.
def filter_main(scope_dir):
    scope = Scope(scope_dir)
    if not scope.loaded():
        print(f"scope_guard --filter: no scope loaded from {scope_dir}", file=sys.stderr)
        sys.exit(1)
    for raw in sys.stdin:
        line = raw.strip()
        # Only "in_scope" passes. Infra hosts (archives, Collaborator) are
        # allowed for the hook but are never recon TARGETS.
        if line and scope.classify(host_of_line(line)) == "in_scope":
            print(line)


# -----------------------------------------------------------------------------
# Mode 3: check   (manual sanity test)
# -----------------------------------------------------------------------------

# Check mode: print the classification of each host given on the command line.
def check_main(scope_dir, hosts):
    scope = Scope(scope_dir)
    for h in hosts:
        n = host_of_line(h)
        print(f"{n:45} {scope.classify(n)}")


# -----------------------------------------------------------------------------
# Entry point
# -----------------------------------------------------------------------------

# Parse the arguments and start one of the three modes. Hook mode takes none,
# because Claude Code passes its data on stdin.
def main():
    ap = argparse.ArgumentParser(description="Scope guard: hook, filter, or check mode.")
    ap.add_argument("--filter", action="store_true", help="filter stdin to in-scope lines")
    ap.add_argument("--check", nargs="+", metavar="HOST", help="classify hosts and exit")
    ap.add_argument("--scope-dir", help="path to the scope/ folder")
    args = ap.parse_args()

    scope_dir = find_scope_dir(args.scope_dir)
    if args.filter:
        filter_main(scope_dir)
    elif args.check:
        check_main(scope_dir, args.check)
    else:
        try:
            hook_main(scope_dir)
        except SystemExit:
            raise                      # deliberate exit codes pass through untouched
        except Exception as exc:       # any bug in this script: fail CLOSED
            block(f"scope_guard internal error ({type(exc).__name__}: {exc}); "
                  "blocking to be safe. Ask the user to check the hook.")


if __name__ == "__main__":
    main()
