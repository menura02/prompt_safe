# Changelog

All notable changes to PromptSafe are documented here. The project follows
[Semantic Versioning](https://semver.org/). It is a proof of concept and stays
on 0.x: minor bumps may contain breaking changes.

## [0.15.0]

Audit fixes (see `docs/AUDIT_2026-12-04.md` and `docs/AUDIT_2026-12-04_round2.md`). Detection code is the same as 0.14.1;
the eval now counts each secret, so its numbers changed (see below).

### Removed
- **Breaking:** `GET /api/policies`. Nothing called it, and its hand-written rule list repeated `analyzer.py`.
- The `action: "BLOCK" | "ALLOW"` field of the service worker's `CHECK_PROMPT` answer; the content script only reads `blocked`.
- Unused parameters: `analyze_prompt(site=)`, `log_incident(timestamp=)` and its string/None `violations` form.

### Changed
- `eval/run_eval.py` counts each secret instead of each type per row; 15 holdout rows (8 in v1, 7 in v2) now list one entry
  per secret. This revealed one hidden miss (`v2-006`, second of two glued keys). Holdout v2: 0.975 / 0.987 / 0.981
  (precision / recall / F1); holdout v1: 0.962 / 1.000. Those 15 rows were read to label them, so they are no longer blind.
- The dashboard table shows the first 300 characters of each prompt; the full text is sent once, in the Inspect payload.

### Fixed
- Closing a fail-closed notice (backend offline, unknown editor, prompt too long, rejected) no longer logs a
  `CANCELLED` incident with no violations and risk 1.0.
- `/dashboard` sends `Cache-Control: no-store`, so the browser does not keep decrypted incidents in its disk cache.

## [0.14.1]

Documentation release. Detection and API behaviour are the same as 0.14.0.

### Added
- README "At a glance" table, per-category eval tables, per-file test counts, API limits table and fail-closed notice table (#31).
- `docs/ARCHITECTURE.md`: limits and timeouts table, file sizes, test and eval-set counts (#31).
- `docs/MANUAL_TEST.md`: rows for the Turkish Claude label, an unknown editor, a too-long prompt and a backend rejection; the Gemini send-button row is marked to run first (#31).

### Changed
- Known limitations and threat model describe 0.14.0 behaviour: fail-closed on unknown editors, `/api/log` re-masking,
  key-file exposure limited to Windows, measured worst-case timings and false-positive rates (#31).
- The end-to-end sequence diagram logs before sending and shows the fail-closed branch (#19).

### Fixed
- The README listed `11111111110` as an invalid TCKN sample; it is checksum-valid. The sample is now `11111111111` (#31).
- The README API key pattern column now matches `analyzer.py` (#31).
- `CHECK_PROMPT` and `LOG_INCIDENT` message shapes in `docs/ARCHITECTURE.md` match the code (#31).
- Dashboard subtitle no longer says "Real-time", and two `main.py` docstrings no longer claim live refresh (#19).
- MANUAL_TEST X1 has the "Kapat" step (#19).

## [0.14.0]

### Added
- Blind holdout v2 eval set (`eval/holdout_v2.jsonl`, 107 synthetic rows written without access to the
  analyzer or the other eval files) with a CI gate at 0.9. v0.13.1 baseline: 0.959 / 0.972; v0.14.0: 0.973 / 1.000 (#10).
- Threat model, limits and an UNVERIFIED manual browser test checklist (`docs/MANUAL_TEST.md`) (#7).
- The extension tells "prompt too long" (over 100,000 characters, checked before calling the backend) and
  "rejected by the backend" (413/422) apart from "backend offline". All three still block (#5).
- Dependabot for pip and GitHub Actions (#6).

### Changed
- TCKN mask is now `*********NN` (2 of 11 digits) instead of `100***0146`; old database rows are not migrated (#8).
- IBAN accepts the card separator set (space, `.`, `-`, `_`, `/`, tab, dash variants, up to 3 characters) and one line
  break, and `TR 33 …`. TCKN accepts one separator character (space, `.`, `-`, `_`, `/`, dash variants; no tab, no double
  space), and a TCKN split across one line break only if it stands alone as a whole digit run. Tab- or double-space-split
  TCKNs are a known, accepted miss (#8).
- The extension calls `http://127.0.0.1:8000` instead of `localhost`, which may resolve to IPv6 (#5).
- Content-script listeners are registered on `window` in the capture phase and the script runs at `document_start` (#4).
- Overlapping matches are merged into one masked span instead of dropping the later match; all findings are reported (#2).
- CI token is read-only; uvicorn, cryptography, jinja2 and pytest are capped below their next major version (#6).

### Fixed
- `/api/analyze` ran the analyzer on the event loop, so one slow request stalled every other request; it now runs in the threadpool (#3).
- The key file is checked for the canonical 44-character Fernet format, because cryptography 51 accepts unpadded keys (#18).
- README dashboard claims ("real-time", "all events") corrected; "Today" is UTC (#7).

### Security
- Redaction leaks: a secret glued after another match, and PEM keys without an END line (literal `\n`, indentation,
  blank lines, space-separated chunks), are now fully masked (#2). Remaining forms (JSON-escaped `\/`, literal `\t`,
  a lone literal `\r`) still leak: #22.
- Fail closed when the chat editor is not recognized: Enter in an unknown editor and clicks on a send button with no
  recognized editor are blocked with a notice instead of sending unchecked (#4, #17). A send button that matches none of
  the known selectors (an edit-submit button such as Claude's Save; Gemini's real button is unverified) still passes on
  click: #27.
- Claude's Turkish send button (`Mesajı gönder`) is matched exactly and intercepted (#4, #17).
- Requests with a `Content-Length` over 1,000,000 bytes get 413 before parsing (chunked bodies are not capped;
  acceptable on loopback); all `/api/*` responses, including early 400/403/413,
  carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` (#3).
- `/api/log` re-masks `justification`, `redacted_prompt` and `value_masked` on the server, so raw values typed by a
  client are not stored (#9). `site`, `violations[].type` and `confidence` are not validated yet: #28.

## [0.13.1]

### Fixed
- CI failed on Python 3.12 because two performance tests used budgets tuned on a
  fast local machine. Budgets now follow the bound that matters: the
  extension's 5 s request timeout, after which it fails closed.
- CI actions moved to Node 24 based releases; extension tests run on Node 22.
- Synthetic keys in `eval/*.jsonl` are written with a JSON `\uXXXX` escape in their
  prefix so secret scanners do not flag them; `json.loads` returns the same text.

## [0.13.0]

### Added
- Detection of TR IBAN (mod-97), JWT, PEM private keys and more API key formats
  (AWS ASIA and contextual secret key, OpenAI service/admin keys, Anthropic,
  GitHub fine-grained tokens, Slack, Stripe).
- Unicode normalization before detection (full-width and other Unicode digits,
  zero-width and soft-hyphen characters); masks are mapped back to the original text.
- Independent holdout eval set (94 prompts) written without access to the
  analyzer; CI gates it at 0.9. Holdout precision / recall: 0.875 / 0.444 -> 0.968 / 0.968.

### Fixed
- Card numbers preceded by another number (`2024 4111 1111 1111 1111`) were missed;
  candidates are now checked on group-aligned windows with Luhn + brand prefix and length.
- Order, invoice and timestamp numbers that happened to pass Luhn were blocked as cards.
- Spaced, dashed or dotted TCKNs and TCKNs glued to letters were missed.
- A key glued to other text (`AKIA..._prod`) was not detected at all; Google keys left a tail unmasked.
- Extension showed IBAN / JWT / private-key findings as "T.C. Kimlik No"; it now writes
  into rich editors via `execCommand('insertText')`, compares approved and sent text
  exactly, and treats a response without `blocked: false` as blocked.
- The unsalted SHA-256 of the prompt was removed from the audit log (short prompts can be brute-forced).
- Key file is created with `O_CREAT|O_EXCL` and mode 0600 (race-free across processes).
- PEM detection was quadratic on repeated BEGIN lines.

### Changed
- Analyzer rewritten as plain functions instead of detector classes.
- `/api/policies` describes all detected types.

## [0.12.0]

### Added
- Labeled synthetic evaluation set (154 prompts) and `eval/run_eval.py`, which
  reports precision / recall / F1 per category and can fail below a threshold.
  Baseline for the v0.9.1 analyzer: precision 0.788, recall 0.414.
- GitHub Actions CI: pytest on Python 3.12 and 3.13, detection eval gate,
  extension tests on Node 20.

## [0.11.0]

### Security
- The raw prompt is no longer stored, not even encrypted. The audit log keeps
  masked violations, the encrypted redacted prompt and justification, and a
  SHA-256 of the original prompt. Existing databases are migrated: the
  `original_prompt` column is cleared, dropped and the file is vacuumed.
- A corrupt or wrong-length key file now stops the service instead of silently
  generating a new key and orphaning old records. Key path is configurable via
  `PROMPTSAFE_KEY_FILE`.
- Fixed a race where concurrent first requests could read a half-written key file.

## [0.10.0]

Breaking: the extension and backend must be updated together (new required header).

### Security
- Decrypted audit logs were readable by the AI sites' own JavaScript and by any
  installed extension (permissive CORS with credentials). CORS is removed; the
  API now requires a Host allowlist (blocks DNS rebinding) and the
  `X-PromptSafe-Client: extension` header on `/api/*` (blocks web pages).
- Strict request schemas: action enum, typed violations, size limits, server-side
  justification check, bounded `limit`/`offset`; lone surrogates no longer cause 500s.
- Error responses no longer leak exception text; API docs endpoints disabled;
  dashboard sends CSP, frame and content-type headers.
- Extension: closed a time-of-check/time-of-use gap (text changed while the
  analysis was running was sent uninspected); the bypass window for synthetic
  sends is now synchronous instead of 250 ms.
- Extension: "Redact & Send" could send the raw text when no redacted version
  existed; JUSTIFIED and REDACTED submissions now wait for the audit log write
  and fail closed if it fails; 5 s request timeout (fail-closed).
- Extension: message sender is verified; `activeTab` and `storage` permissions
  removed; modal uses a closed Shadow Root; raw prompt is no longer sent to the log.

### Changed
- Claude send-button selector no longer falls back to "first button with an SVG".
- Extension tests moved to `extension/tests/` with a shared test harness;
  previously some async tests could never fail.

### Removed
- Unused policy sync / health-check message handlers in the extension.

## [0.9.2]

### Fixed (documentation)
- Encryption was described as AES-256; Fernet uses AES-128-CBC with HMAC-SHA256.
- Shadow DOM description contradicted the code; overstated compliance and
  "enterprise-grade" claims were toned down to what the PoC actually does.
- Google API key example had an invalid length.

### Added
- "Known Limitations" and "Towards production" sections in the README.

## [0.9.1]

### Fixed
- Backend reported version `1.0.0` while the extension was `0.9.0`; the version
  now comes from a single source (`backend/version.py`).
- `requirements.txt` pins could not be installed on Python 3.12+; switched to
  tested ranges and added the missing `httpx` test dependency.
- README "run from project root" command did not work; it now uses `--app-dir backend`.

### Removed
- Development scratch files that were committed by mistake (`.agents/`,
  `commit_message.txt`, compiled `__pycache__` files).
- Duplicate root `tests/` wrappers that broke `pytest` collection; `pytest.ini`
  now points at `backend/tests`.
- `verify_e2e_live.py`, which wrote test rows into the real audit database.

## [0.9.0]
- Initial proof of concept: Chrome MV3 extension, FastAPI analyzer, encrypted SQLite audit log, dashboard.
