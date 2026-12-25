# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| 0.1.x | no (upgrade: 0.2.0 fixes argument-rule bypasses and unaudited failures, see CHANGELOG) |

## Reporting a vulnerability

Please report security issues privately through GitHub's private vulnerability reporting
(the repository's **Security** tab, "Report a vulnerability"). Do not open a public issue for a
bypass. Include the policy (redact secrets), the tool call or tool result that gets through, and
what you expected. You should get a reply within 7 days. Fixes are released as a patch version
with a regression test and a CHANGELOG entry that credits the reporter unless you ask otherwise.

## What counts as a vulnerability

- A call executes that the configured policy should have refused or sent for approval
  (tiers, allow/deny lists, caller scopes, schema, argument rules, strict-JSON check).
- A decision is not written to the audit log, or the hash chain verifies after an edit,
  deletion or reordering.
- A secret listed under an upstream's `secrets` reaches a tool result or the audit log, or one
  upstream process can read another upstream's credentials.
- The HTTP front end accepts a request without a valid token when `http.clients` is set.
- The proxy crashes or hangs on attacker-controlled input (arguments or tool results).

## Known limits (not vulnerabilities)

These are documented design limits; see the README's threat model.

- The prompt-injection sanitiser is a heuristic filter (plus an optional LLM classifier). It
  misses attacks and flags benign text; measured rates are in docs/STUDY.md. It is a signal,
  not a boundary.
- Argument rules only bound what they describe. Examples measured in the scale-up study:
  several refunds each under the cap, contact data written as "name at domain dot com", in
  HTML entities, base64 or as phone numbers.
- The audit log is tamper-evident, not tamper-proof: whoever can rewrite the whole file can
  rebuild the chain. Ship it off the host if that matters.
- Only tools are proxied; resources, prompts, sampling and elicitation are not forwarded.
- `approval.mode: auto` approves everything and exists for tests.
