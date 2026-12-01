# Changelog

All notable changes to PromptSafe are documented here. The project follows
[Semantic Versioning](https://semver.org/). It is a proof of concept and stays
on 0.x: minor bumps may contain breaking changes.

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
