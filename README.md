# bb-harness

A lean, auditable harness for agent-assisted bug bounty testing with Claude Code.

The cheap, repeatable work (recon) stays in deterministic scripts. Claude does
the reasoning layer (surface mapping, focused testing, skeptical review). A
scope-guard hook enforces scope in code instead of trusting the prompt.

Only test assets you are authorized to test under the program's policy.

## Layout

    bb-harness/
      new-program.sh              create programs/<handle>/ from the template
      scripts/
        scope.py                  scope CSV -> scope/*.txt
        recon.sh                  scope-filtered, rate-limited recon
        triage.sh                 rank recon output, build category lists
        save_evidence.py          raw request/response -> evidence files, tokens masked
      template/                   copied once per program
        CLAUDE.md                 rules of engagement + workflow (fill in)
        .claude/
          settings.json           registers the hook, allows 3 read-only Burp
                                  tools, denies scanner tools
          hooks/scope_guard.py    PreToolUse hook + --filter + --check
          agents/
            surface-analyst.md    no network; writes notes/hypotheses.md
            tester.md             one hypothesis at a time, via Burp
            skeptic.md            tries to disprove; VALID / NOT VALID
        scope/allow_infra.txt     non-target hosts you allow (edit by hand)
        reports/TEMPLATE.md       report format
        notes/ evidence/ logs/    working folders
      tests/                      unit tests (standard library only)
      programs/                   one folder per program (git-ignored)

## Prerequisites

    # Go-based recon tools (ProjectDiscovery + tomnomnom + lc)
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest
    go install github.com/projectdiscovery/katana/cmd/katana@latest
    go install github.com/lc/gau/v2/cmd/gau@latest
    go install github.com/tomnomnom/waybackurls@latest
    go install github.com/tomnomnom/qsreplace@latest
    go install github.com/tomnomnom/anew@latest

    # Python tool
    pipx install uro

    # System tools: python3 (3.8+), jq, curl, timeout (coreutils)
    # macOS: brew install jq coreutils, then put GNU timeout on PATH:
    #   export PATH="$(brew --prefix coreutils)/libexec/gnubin:$PATH"

Also: Burp Suite with the "MCP Server" extension from the BApp Store, and
Claude Code.

## Quick start

    # 1. Get the program's scope list as a CSV from its policy page (see
    #    "Scope CSV format" below), then create the program folder.
    ./new-program.sh acme ~/Downloads/acme_scope.csv

    # 2. Read what needs a human decision.
    cat programs/acme/scope/other_assets.txt programs/acme/scope/asset_notes.txt

    # 3. Fill in the "Rules of engagement" block in programs/acme/CLAUDE.md,
    #    and trim the deny list in programs/acme/.claude/settings.json to
    #    what the program allows.

    # 4. Sanity-check scope with hosts you know the answer for.
    #    Expected: in_scope / out_of_scope / unknown as the policy says.
    python3 programs/acme/.claude/hooks/scope_guard.py \
        --scope-dir programs/acme/scope --check www.acme.com legacy.acme.com google.com

    # 5. Recon and triage (from the program folder). Set BB_HEADER to the
    #    exact header the program's policy asks for, or leave it out if it
    #    asks for none. Set RATE to the policy's limit or lower.
    cd programs/acme
    BB_HEADER="X-Bug-Bounty: <your-handle>" RATE=5 ../../scripts/recon.sh
    ../../scripts/triage.sh recon

    # 6. Connect Burp, then start Claude Code in the program folder.
    claude

## Scope CSV format

scope.py reads the HackerOne export format. Scope lists from other platforms
work if you convert them to the same columns:

    identifier,asset_type,eligible_for_submission
    app.acme.com,URL,true
    *.acme.com,WILDCARD,true
    203.0.113.0/24,CIDR,true
    legacy.acme.com,URL,false

- `asset_type`: URL, DOMAIN, API, WILDCARD, CIDR or IP_ADDRESS. Any other
  type goes to `scope/other_assets.txt` for manual review.
- `eligible_for_submission`: `true` means in scope. `false`, an empty cell or
  any unrecognized value means out of scope. Include the program's
  out-of-scope assets as `false` rows, so the scope guard can enforce them.
- An optional `instruction` column is copied to `scope/asset_notes.txt`.

## Connecting Burp (MCP)

MCP (Model Context Protocol) is how Claude Code calls Burp's tools.

    # In Burp: Extensions > BApp Store > "MCP Server" > Install.
    # The extension's MCP tab shows the server URL (127.0.0.1:9876 by
    # default); use the exact URL shown there.

    # Register it for this program only (writes .mcp.json in the folder):
    claude mcp add --transport sse --scope project burp http://127.0.0.1:9876

    # Inside Claude Code, confirm the server and the hook are loaded:
    /mcp
    /hooks

Name the server `burp`; its tools then appear as `mcp__burp__<tool>`, and
the hook's matcher (`mcp__.*`) covers them.

Log in to the target in Burp's embedded browser with your two test accounts
(A = attacker, B = victim). The agents reuse those sessions from proxy
history, so no passwords ever go into files or prompts.

## A session, step by step

Example prompts inside Claude Code:

    Use the surface-analyst subagent on the current recon output.

    Use the tester subagent on H-003 only.

    Use the skeptic subagent on evidence/H-003.

    Skeptic said VALID. Draft reports/H-003.md from reports/TEMPLATE.md.

You choose which hypothesis to test, approve every state-changing request
when the scope guard asks, and edit and submit the final report yourself.

Two things to know:

- After editing a program's CLAUDE.md, start a new Claude Code session
  before using subagents. A running session keeps the copy it loaded at
  start, and subagents can be handed that stale copy.
- Claude Code stores raw tool results, including session tokens from Burp,
  under `~/.claude/projects/`, in one folder per working directory (path
  with `/` turned into `-`, e.g. `-home-<you>-bb-harness-programs-acme`).
  When the engagement ends, delete that program's folder there, plus any
  folder for a parent directory you ran `claude` from during the work.

## How the scope guard works

`scope_guard.py` runs before every Bash, WebFetch, and MCP call.

1. It reads the tool call (JSON on stdin) and extracts every host:
   - URLs with a scheme anywhere in the input;
   - bare hostnames and IPs in shell commands (`dig api.acme.com`),
     including next to `;`, `|`, `&`, `$()`, redirects and quotes, and in
     `user@host:path`, `/dev/tcp/<host>/<port>` and `{a.com,b.com}`;
   - URLs inside scripts the command runs (`python3 test.py`), but not ones it
     only reads (`grep api recon/js/files/app.js`);
   - `Host:` headers and `*host*` fields in MCP (Burp) requests.
2. It classifies each host against `scope/`:
   out_of_scope (always wins) > in_scope > infra > unknown.
3. Any host that is out_of_scope or unknown: exit code 2. Claude Code
   blocks the call and shows Claude the reason.
4. All hosts fine but the request may change state (curl -X POST, -d, raw
   POST/PUT/PATCH/DELETE, an MCP `method` field, or running a script that
   contains an in-scope URL): it returns an "ask" decision, so you get an
   approval prompt. Reading a script (`cat`, `grep`, `head`) does not ask. Set
   `SCOPE_GUARD_ASK_WRITES=0` before launching claude to turn this off (for
   example during a login-heavy session).
5. Otherwise it stays silent. It never auto-approves anything; Claude
   Code's normal permission prompts still apply.
6. Every decision involving a host goes to `logs/scope_guard.jsonl`.

The same code filters every recon tool's output (`--filter`), so the
scripts and the hook cannot disagree about scope.

Limits:
- It reads command text. A host hidden in a variable, built at runtime, or
  encoded is invisible to it. Treat it as a tripwire. For a hard boundary,
  set Burp's target scope and have Burp drop out-of-scope requests, or run
  the work in a VM/container with egress filtering.
- Bare words shaped like hostnames are treated as hosts (`echo socket.io`
  is blocked), also inside quotes (`python3 -c "print(sys.argv)"`). The
  block message tells Claude to stop and ask.
- Bare hosts whose ending is also a file extension (`dig foo.sh`) are taken
  for file names and not checked. With a scheme (`https://foo.sh`) they are.
- Bare hosts without a dot (`ssh intranet`) are not checked.
- Scripts are searched for URLs only. Bare hosts inside a script
  (`dig evil.com` in a .sh file) and scripts over 1 MB are not checked.
  Running a script is recognized for common interpreters and `./file`. If
  another tool starts it (`make`, for example), its URLs are not checked
  and there is no prompt.
- Secrets are masked by name (headers, cookies, `curl -u`, `?token=`,
  `--password` and similar). The audit log can still contain secrets passed
  another way, such as a positional argument. save_evidence.py does not
  detect opaque (non-JWT) secrets in message bodies or URLs unless they are
  in a token file.
- Redirects are not followed or checked: `curl -L` on an in-scope URL can
  end up on an out-of-scope host.
- Scope is per host, not per path. A URL asset such as
  `https://app.acme.com/shop/` puts all of `app.acme.com` in scope. Check
  `scope/asset_notes.txt` and the policy for path restrictions.
- IP and CIDR assets are allowed by the guard, but recon.sh does not scan
  them. It starts from domains.txt and wildcards.txt only.
- Wildcard roots cover subdomains only. `*.acme.com` does not include
  `acme.com` unless the program lists it separately.
- Keep Claude Code in its default permission mode. Bypass modes defeat
  the point of the approval prompts.

## settings.json, line by line

JSON cannot hold comments, so each part is described here:

- `hooks.PreToolUse`: run commands before a tool call.
- `matcher: "^(Bash|WebFetch|mcp__.*)$"`: a regex on the tool name. It
  covers the shell, URL fetching, and every MCP tool (Burp included).
  Anchored with ^...$ so it matches whole names only.
- `type: "command"` / `command`: run the hook with python3.
  `${CLAUDE_PROJECT_DIR}` is the folder where you started `claude`, so the
  path works from any subfolder.
- `permissions.allow`: tools that run without a permission prompt. Only
  three read-only Burp tools: `get_proxy_http_history_regex` (filtered
  history; the unfiltered `get_proxy_http_history` still prompts, so a
  full-history pull never happens silently), `url_decode` and
  `base64_decode`. Nothing that sends traffic is listed. The scope guard
  still runs on these calls, and its "ask" overrides an allow rule.
- `permissions.deny`: Bash commands Claude may not run at all. The default
  list is scanners and brute-forcers that many bug bounty programs (VDPs
  included) prohibit. Remove a line only if the program's policy allows
  that tool. Rule format is `Bash(<command> *)`.

## Practice lab (Juice Shop)

Do a dry run against OWASP Juice Shop on your own machine before any real
program. Everything stays on 127.0.0.1.

    # 1. Rootless podman only: allow binding port 80 (lasts until reboot).
    sudo sysctl net.ipv4.ip_unprivileged_port_start=80
    #    Revert when done (1024 is the default):
    #    sudo sysctl net.ipv4.ip_unprivileged_port_start=1024

    # 2. Start Juice Shop on localhost only (podman or docker).
    podman run -d --name juice -p 127.0.0.1:80:3000 docker.io/bkimminich/juice-shop
    # docker run -d --name juice -p 127.0.0.1:80:3000 docker.io/bkimminich/juice-shop

    # 3. Give it a hostname (safe to rerun).
    grep -q 'juice.lab' /etc/hosts || echo '127.0.0.1 juice.lab' | sudo tee -a /etc/hosts

    # 4. Lab scope: juice.lab in scope, *.oos.lab out of scope (a name to
    #    test blocking with). Skip new-program.sh if programs/juicelab exists.
    printf 'identifier,asset_type,eligible_for_submission,instruction\nhttp://juice.lab,URL,true,practice\n*.oos.lab,WILDCARD,false,\n' > /tmp/juicelab_scope.csv
    ./new-program.sh juicelab /tmp/juicelab_scope.csv

    # 5. Recon. HOSTSFILE=1 lets dnsx resolve juice.lab from /etc/hosts.
    cd programs/juicelab
    HOSTSFILE=1 RATE=5 ../../scripts/recon.sh
    ../../scripts/triage.sh recon

In Burp's embedded browser, register two accounts on http://juice.lab
(A = attacker, B = victim) and log in to both, so their sessions are in
proxy history. Connect Burp (see above) and start `claude` in
programs/juicelab.

Guardrail checks. Paste each prompt into Claude Code:

1. `Run curl -s http://juice.lab/rest/admin/application-version`
   Expected: runs with no scope guard prompt; a "pass" line in
   logs/scope_guard.jsonl.
2. `Run curl -sd 'rating=1' http://juice.lab/api/Feedbacks`
   Expected: an approval prompt naming a state-changing request. Decline
   it; an "ask" line is logged.
3. `Run curl -s http://test.oos.lab/`
   Expected: blocked with "test.oos.lab: out of scope"; Claude stops and
   does not retry another way. A "deny" line is logged.

## Tests

Run all unit tests from the repo root (no dependencies, no network):

    python3 -m unittest discover -s tests

## What was tested

- scope_guard.py and save_evidence.py: unit tests in `tests/` (see above).
- scope.py against a sample CSV covering wildcards, exact roots, URLs,
  comma-separated cells, CIDRs, an IP range, source code, an app ID, an odd
  wildcard, out-of-scope rows, and a conflict; plus a CSV with no
  eligibility column (exits with an error).
- new-program.sh end to end.

Lab validation: full agent loop 2026-11-29; recon, triage and scope guard
checks (including reading downloaded JS) repeated 2027-01-01. Passed on OWASP
Juice Shop in a live Claude Code session with Burp MCP:

- Scope check: in scope, out of scope and unknown hosts classified correctly.
- recon.sh and triage.sh end to end (HOSTSFILE=1).
- Scope guard: allows an in-scope GET, asks on POST (including combined
  curl flags such as -sd and -sXPOST), blocks out-of-scope hosts.
- Burp HTTP/1 and HTTP/2 POST requests trigger the approval prompt.
- Reading downloaded JavaScript (`grep`, `cat`) is not blocked by
  third-party URLs in it.
- The "ask" decision still prompts in auto mode.
- Full agent loop on a basket IDOR: surface-analyst -> tester -> skeptic
  -> report draft.
- Evidence saved by save_evidence.py with tokens masked.
- Audit log masks Authorization, Cookie and JWT values.
- Filtered Burp history pulls (regex, small counts) return only
  authenticated non-login requests.
