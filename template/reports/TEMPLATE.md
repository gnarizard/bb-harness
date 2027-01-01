# <Vulnerability class> in <feature> allows <attacker> to <impact>

<!-- Title formula: what, where, who, what they can do. Example:
     "IDOR in /api/v2/invoices/{id} lets any user download other users' invoices" -->

## Summary
<2-3 sentences: the flaw, where it is, and why it matters. No hype.>

## Asset
- Host: <in-scope host exactly as listed in the program scope>
- Endpoint: <METHOD /path>
- Weakness: <CWE-xxx name>

## Severity
CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_  (<score> <rating>)
<One line per metric that is not obvious. Add the program's own severity
rating if its policy defines one.>

## Steps to reproduce
Accounts used (both owned by me): A = <attacker>, B = <victim>.
1. <step, with the exact request below>
2. <step>
3. <observe: what proves it>

```http
<raw request from evidence/H-###/0N-request.txt, tokens kept as <TOKEN_A> / <TOKEN_B>>
```

```http
<relevant part of the response>
```

## Impact
<What a real attacker gains, against whom, at what scale. Name the data or
action. State preconditions honestly.>

## Remediation
<One or two concrete suggestions, e.g. enforce object ownership check on the
server for every /invoices/{id} request.>

## Notes
- Accounts and data: <which accounts were used, and whether any other user's
  data was accessed>
- <Anything else the triager should know: rate of requests, cleanup done.>
- AI assistance: <how AI tooling was used, and which steps you reproduced
  manually>
