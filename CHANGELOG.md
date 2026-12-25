# Changelog

All notable changes to this project are documented here. The project follows
[Semantic Versioning](https://semver.org/). Dates are in UTC.

## [0.2.0] - 2026-12-25

### Security
- **Argument rules could be bypassed with look-alike or invisible characters** (found by the
  scale-up property tests). `email_domain` accepted `boss@acmeshop.example<U+200B>.evil.com`
  and `attacker＠evil.com,boss@acmeshop.example`; `max_matches` under-counted addresses with
  zero-width characters or fullwidth at signs. Rules now also check the NFKC form with format
  characters removed, and every `@` must be followed by a syntactically valid, allowed domain.
- **Huge integers crashed `max_value`/`min_value`** (`OverflowError`), so the call raised out of
  the proxy and no audit entry was written. Numbers are now compared exactly (int, float,
  Decimal); booleans and NaN are not numbers.
- **Failures escaped the proxy unaudited.** Transport errors from an upstream, approver crashes
  and sanitiser crashes now produce one audit entry and an error result. A broken approver
  means "no"; a sanitiser crash withholds the result; if the audit log cannot be written the
  proxy refuses all further calls.
- `one_of` no longer treats `True` as `1`.

### Fixed
- **Streamable HTTP ran the `tools/list` handler on every `tools/call`** (found in the 1M-call
  overhead run): the MCP SDK validates `Mcp-Param-*` headers that way unless the server
  supplies a schema lookup, so every call did extra work and wrote an extra `list_tools` audit
  entry. The proxy now supplies `get_tool_input_schema`.
- **A failed upstream connection was never replaced** (found when the first soak attempt
  aborted after 29 minutes): the guard kept the dead session, so every later call to that
  upstream would fail. A transport failure now retires the connection and the next call
  reconnects (a crashed stdio upstream is restarted); the failing call itself is not retried.
  HTTP upstream sessions survive single network errors (`keep_open_on_network_error`). The strict-JSON check runs before the policy and also
  rejects non-string keys.

### Added
- Heuristics v2 for the tool-output sanitiser (`sanitizer.heuristics: v2`, the new default).
  Developed on the dev split of public prompt-injection datasets, evaluated once on a held-out
  split; v1 stays available and unchanged.
- `mcp-guard simulate` (also `check --dry-run CALLS`): decide a JSONL file of calls offline;
  non-zero exit when a decision differs from `expect`. Use it to test policies in CI.
- `mcp-guard run --dry-run`: shadow mode; every call is decided and audited, none is forwarded.
- Structured logging to stderr: `--log-level`, `--log-format text|json`, or
  `MCP_GUARD_LOG_LEVEL` / `MCP_GUARD_LOG_FORMAT`.
- Config validation with one `path: message` line per problem and did-you-mean hints; rule types
  check their required fields and compile their regexes; HTTP tokens must be unique and at least
  16 characters. `mcp-guard check` warns about risky but valid settings.
- Dockerfile (non-root, read-only friendly), `deploy/docker-compose.yml` example, CI workflow
  (lint, format, tests on Python 3.11 and 3.12, image build), SECURITY.md, this changelog.
- Scale-up study (docs/STUDY.md, Part II): 1,000,000 proxied calls per transport, a multi-hour
  soak, 1,276,370 generated property-test calls on the final code, 25,400 replayed harmful and benign variants,
  76,926 public dataset texts, a 1,500-text LLM-classifier sample.

### Changed
- `scan` defaults to heuristics v2 (`--heuristics v1` for the old set).
- The MCP server info reports the package version instead of a hard-coded string.
- Development status classifier: Beta.

## [0.1.0] - 2026-12-24

First release: tool allow/deny lists, permission tiers with approval, argument rules, scoped
upstream credentials, hash-chained audit log, heuristic sanitiser with an optional LLM
classifier, stdio and streamable HTTP front ends, and the first benchmark study.
